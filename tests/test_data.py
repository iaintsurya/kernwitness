import io
import json
import tarfile
import zlib

import pytest

from kernwitness import data

COMMIT = "083775310ce4fa21fa80f82b852f85de05f30329"
DYADS = [["5.10", "aaa", "6.1", COMMIT]]
PATCH = f"From {COMMIT} Mon Sep 17 00:00:00 2001\nSubject: fix\n\ndiff --git a/x.c b/x.c\n"
BOT_CHECK = "<!doctype html><title>Making sure you're not a bot!</title>"


@pytest.fixture
def serve(tmp_path, monkeypatch):
    """Point the cache at an empty folder and answer downloads with the given bodies, in order."""
    monkeypatch.setattr(data, "CACHE", tmp_path)

    def answers(*bodies):
        left = [b if isinstance(b, bytes) else b.encode() for b in bodies]
        monkeypatch.setattr(data, "_open", lambda url: io.BytesIO(left.pop(0)))

    return answers


@pytest.mark.parametrize("page", [BOT_CHECK, "", PATCH.replace(COMMIT, "f" * 40)])
def test_only_the_requested_patch_is_cached(serve, page):
    serve(page, PATCH)
    with pytest.raises(ValueError):
        data.patch(DYADS)
    assert data.patch(DYADS) == PATCH
    assert data.patch(DYADS) == PATCH  # from the cache: there is no third answer


def test_bot_check_page_already_in_the_cache_is_replaced(serve):
    data._cached(f"patch-{COMMIT}", lambda: BOT_CHECK)
    serve(PATCH)
    assert data.patch(DYADS) == PATCH
    assert data.patch(DYADS) == PATCH


def cve_archive(count):
    """A gzipped tar of CVE records, and the same archive cut off between two files."""
    raw = io.BytesIO()
    record = json.dumps({"containers": {"cna": {"affected": [{"programFiles": ["fs/x.c"]}]}}}).encode()
    with tarfile.open(fileobj=raw, mode="w") as tar:
        for number in range(count):
            for kind, body in (("json", record), ("dyad", b"5.10:aaa:6.1:bbb\n")):
                member = tarfile.TarInfo(f"vulns-x/cve/published/2026/CVE-2026-{number:05}.{kind}")
                member.size = len(body)
                tar.addfile(member, io.BytesIO(body))
    packer = zlib.compressobj(1, wbits=31)
    cut = (count - 500) * 2048  # each CVE takes 2 headers and 2 bodies of 512 bytes
    first = packer.compress(raw.getvalue()[:cut]) + packer.flush(zlib.Z_SYNC_FLUSH)
    return first + packer.compress(raw.getvalue()[cut:]) + packer.flush(), first


def test_cve_list_is_downloaded_by_commit(monkeypatch):
    # on 2 January 2027 vulns-master.tar.gz was an empty file, while the archive named by commit was fine
    whole, _ = cve_archive(10_000)
    pages = {
        f"{data.VULNS_URL}/info/refs": f"{'a' * 40}\trefs/heads/other\n{COMMIT}\trefs/heads/master\n".encode(),
        f"{data.VULNS_URL}/snapshot/vulns-{COMMIT}.tar.gz": whole,
    }
    monkeypatch.setattr(data, "_open", lambda url: io.BytesIO(pages.get(url, b"")))
    assert len(data._build_cves()) == 10_000


def test_cut_off_cve_list_is_refused(monkeypatch):
    whole, cut_off = cve_archive(10_600)  # the cut leaves more than the 10,000 records we insist on
    monkeypatch.setattr(data, "_vulns_snapshot", lambda: "")
    monkeypatch.setattr(data, "_open", lambda url: io.BytesIO(whole))
    assert len(data._build_cves()) == 10_600
    monkeypatch.setattr(data, "_open", lambda url: io.BytesIO(cut_off))
    with pytest.raises(EOFError):
        data._build_cves()


def test_failed_download_is_one_clear_line(serve, monkeypatch):
    from kernwitness import cli, filters

    monkeypatch.setattr(filters, "read_host", lambda: filters.Host("7.3.6", (7, 3, 6), "x86_64", {}, set()))
    monkeypatch.setattr("sys.argv", ["kernwitness", "scan", "--no-ai"])
    serve(*[BOT_CHECK] * 4)
    with pytest.raises(SystemExit, match="Could not load the public CVE data"):
        cli.main()
