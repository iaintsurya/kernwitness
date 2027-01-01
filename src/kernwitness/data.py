"""Download and cache the public data: kernel CVE records, kernel source metadata, KEV, EPSS, patches."""

import csv
import gzip
import io
import json
import lzma
import os
import posixpath
import re
import tarfile
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPException
from pathlib import Path

CACHE = Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache")) / "kernwitness"
VULNS_URL = "https://git.kernel.org/pub/scm/linux/security/vulns.git"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
PATCH_URL = "https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/patch/?id="
MAX_AGE = 24 * 3600


class DownloadError(Exception):
    pass


CVE_FILE = re.compile(r"cve/published/\d+/(CVE-\d+-\d+)\.(dyad|json)$")
DOC_DIRS = ("Documentation/admin-guide/", "Documentation/userspace-api/", "Documentation/networking/ip-sysctl.rst")


def _open(url):
    # git.kernel.org answers browser-like clients with a challenge page
    request = urllib.request.Request(url, headers={"User-Agent": "curl/8"})
    return urllib.request.urlopen(request, timeout=60)


def _cached(name, build, max_age=None):
    path = CACHE / f"{name}.json.gz"
    if path.exists() and (max_age is None or time.time() - path.stat().st_mtime < max_age):
        return json.loads(gzip.decompress(path.read_bytes()))
    value = build()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(f".{os.getpid()}.tmp")
    tmp.write_bytes(gzip.compress(json.dumps(value).encode(), 3))
    tmp.replace(path)
    return value


def parse_dyad(text):
    """Lines of introduced_version:commit:fixed_version:commit. A fixed version of 0 means unfixed."""
    return [line.split(":") for line in text.splitlines() if line and line[0] != "#"]


def parse_record(record):
    cna = record["containers"]["cna"]
    affected = cna.get("affected", [])
    description = next((d["value"] for d in cna.get("descriptions", []) if d["lang"].startswith("en")), "")
    return {
        "title": cna.get("title", ""),
        "description": description,
        "files": sorted({f for a in affected for f in a.get("programFiles", [])}),
        "cvss": next((m["cvssV3_1"]["vectorString"] for m in cna.get("metrics", []) if "cvssV3_1" in m), None),
        "score": next((m["cvssV3_1"]["baseScore"] for m in cna.get("metrics", []) if "cvssV3_1" in m), None),
        # the record's own semver list; only used to cross-check the dyad filter
        "semver": next((a["versions"] for a in affected if a.get("defaultStatus") == "affected"), None),
    }


def _vulns_snapshot():
    """Address of the newest CVE archive. Named by commit, because the server can keep a broken copy under "master"."""
    refs = _open(f"{VULNS_URL}/info/refs").read().decode(errors="replace")
    match = re.search(r"^([0-9a-f]{40})\trefs/heads/master$", refs, re.M)
    if match is None:
        raise RuntimeError("git.kernel.org did not say which CVE list is the newest")
    return f"{VULNS_URL}/snapshot/vulns-{match[1]}.tar.gz"


def _build_cves():
    cves = {}
    # unpacked by gzip, because tarfile's own "r|gz" can take a download that was cut off for a complete one
    with tarfile.open(fileobj=gzip.GzipFile(fileobj=_open(_vulns_snapshot())), mode="r|") as tar:
        for member in tar:
            match = CVE_FILE.search(member.name)
            if not match:
                continue
            body = tar.extractfile(member).read().decode()
            entry = cves.setdefault(match[1], {})
            if match[2] == "dyad":
                entry["dyads"] = parse_dyad(body)
            else:
                entry.update(parse_record(json.loads(body)))
    complete = {k: v for k, v in cves.items() if "dyads" in v and "files" in v}
    if len(complete) < 10_000:
        raise RuntimeError(f"only {len(complete)} CVE records downloaded; refusing to use a partial list")
    return complete


def source_url(version):
    # x.y.0 is released as linux-x.y
    name = re.sub(r"^(\d+\.\d+)\.0$", r"\1", version)
    return f"https://cdn.kernel.org/pub/linux/kernel/v{version.split('.')[0]}.x/linux-{name}.tar.xz"


def _build_source(version):
    makefiles, kconfig, docs = {}, {}, {}
    with tarfile.open(fileobj=lzma.LZMAFile(_open(source_url(version))), mode="r|") as tar:
        for member in tar:
            if not member.isfile():
                continue
            name = member.name.split("/", 1)[-1]
            base = posixpath.basename(name)
            if base in ("Makefile", "Kbuild"):
                directory = posixpath.dirname(name)
                text = tar.extractfile(member).read().decode(errors="replace")
                makefiles[directory] = makefiles.get(directory, "") + text + "\n"
            elif base.startswith("Kconfig"):
                kconfig.update(parse_kconfig(tar.extractfile(member).read().decode(errors="replace")))
            elif name.endswith(".rst") and name.startswith(DOC_DIRS):
                docs[name] = tar.extractfile(member).read().decode(errors="replace")
    if "" not in makefiles or not docs:
        raise RuntimeError(f"kernel source {version} is incomplete")
    return {"makefiles": makefiles, "kconfig": kconfig, "docs": docs}


def parse_kconfig(text):
    """Map option name to its help text."""
    found, name, in_help = {}, None, False
    for line in text.splitlines():
        words = line.split()
        if line[:1].strip():  # column 0 text ends any help block
            name = words[1] if words[0] in ("config", "menuconfig") and len(words) > 1 else None
            in_help = False
        elif in_help and words:
            found.setdefault(name, []).extend(words)
        elif name and words == ["help"]:
            in_help = True
    return {option: " ".join(words) for option, words in found.items()}


def _build_kev():
    return [v["cveID"] for v in json.load(_open(KEV_URL))["vulnerabilities"]]


def _build_epss():
    lines = io.TextIOWrapper(gzip.GzipFile(fileobj=io.BytesIO(_open(EPSS_URL).read())))
    next(lines)  # model version comment
    return {row["cve"]: float(row["epss"]) for row in csv.DictReader(lines)}


def load(version):
    """Return (cves, source, kev, epss), downloading whatever is missing at the same time."""
    with ThreadPoolExecutor(4) as pool:
        jobs = [
            pool.submit(_cached, "cves", _build_cves, MAX_AGE),
            pool.submit(_cached, f"source-{version}", lambda: _build_source(version)),
            pool.submit(_cached, "kev", _build_kev, MAX_AGE),
            pool.submit(_cached, "epss", _build_epss, MAX_AGE),
        ]
        try:
            cves, source, kev, epss = [job.result() for job in jobs]
        except (OSError, EOFError, ValueError, RuntimeError, HTTPException, tarfile.TarError, lzma.LZMAError) as error:
            raise DownloadError(f"{type(error).__name__}: {error}") from error
    return cves, source, set(kev), epss


def patch(dyads):
    """The fix commit's patch text, or '' when no fix exists."""
    commit = next((d[3] for d in reversed(dyads) if len(d) >= 4 and d[2] != "0"), None)
    if commit is None:
        return ""
    if not re.fullmatch(r"[0-9a-f]{12,40}", commit):
        raise ValueError(f"bad commit id {commit!r}")
    name, start = f"patch-{commit}", f"From {commit}"

    def download():
        text = _open(PATCH_URL + commit).read(400_000).decode(errors="replace")
        if not text.startswith(start):
            raise ValueError("git.kernel.org sent something that is not this patch, perhaps a bot check")
        return text

    text = _cached(name, download)
    if not text.startswith(start):  # saved before downloads were checked
        (CACHE / f"{name}.json.gz").unlink()
        text = _cached(name, download)
    return text
