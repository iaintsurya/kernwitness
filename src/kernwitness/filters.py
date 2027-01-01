"""Plain-code filters. This is the only place allowed to call a CVE "not affected".

Every rule fails open: when a file or version cannot be understood, the CVE is kept.
"""

import gzip
import platform
import posixpath
import re
from collections import namedtuple
from functools import cached_property
from pathlib import Path

# distros whose kernels follow upstream release numbers; others backport fixes silently
UPSTREAM_DISTROS = {"arch", "fedora", "gentoo", "nixos"}
ARCH_DIRS = {"x86_64": "x86", "aarch64": "arm64"}

OUT_OF_RANGE, NOT_BUILT, NOT_LOADED, UNKNOWN, BUILTIN, LOADED = (
    "out_of_range", "not_built", "not_loaded", "unknown", "builtin", "loaded",
)
LIVE = {UNKNOWN, BUILTIN, LOADED}

Host = namedtuple("Host", "release version arch config modules")


class UnsupportedDistro(Exception):
    pass


def parse_version(text):
    text = text.split("-")[0]
    return tuple(map(int, text.split("."))) if re.fullmatch(r"\d+(\.\d+)+", text) else None


def _branch(version):
    return version[:3] if version[0] == 2 else version[:2]


def _reached(version, kernel):
    """True if a change released in `version` is in `kernel`. Stable releases only count on their own branch."""
    if version is None or version > kernel:
        return False
    return version == _branch(version) or _branch(version) == _branch(kernel)


def in_range(dyads, kernel):
    """True unless every bug-introducing commit is absent from `kernel` or fixed in it."""
    groups = {}
    for line in dyads:
        if len(line) < 4:
            return True
        groups.setdefault(line[1], []).append(line)
    if not groups:
        return True
    for lines in groups.values():
        introduced = lines[0][0]
        start = parse_version(introduced)
        if introduced != "0" and start is not None and not _reached(start, kernel):
            continue
        if not any(line[2] != "0" and _reached(parse_version(line[2]), kernel) for line in lines):
            return True
    return False


def in_range_semver(versions, kernel):
    """Same question answered from the CVE record's own version list. Cross-check only."""
    for v in versions:
        if v["status"] != "unaffected":
            continue
        low = parse_version(v["version"]) or (0,)
        if "lessThan" in v:
            if low <= kernel < parse_version(v["lessThan"]):
                return False
        elif v.get("lessThanOrEqual") == "*":
            if low <= kernel:
                return False
        elif v.get("lessThanOrEqual", "").endswith(".*"):
            branch = parse_version(v["lessThanOrEqual"][:-2]) or ()
            if kernel[: len(branch)] == branch and low <= kernel:
                return False
    return True


class Build:
    """Maps a source file to how it ends up in this kernel, using Kbuild makefiles and .config."""

    RULE = re.compile(r"^\s*([\w-]+?)-(y|m|objs|\$\(CONFIG_(\w+)\))\s*[:+]?=\s*(.*)$", re.M)
    # "$(obj)/i915-display/%.o: $(srctree)/drivers/gpu/drm/i915/display/%.c": one driver compiling another's files
    SHARED = re.compile(r"^\$\(obj\)/(\S*)%\.o:\s*\$\(srctree\)/(\S*)%\.c\b", re.M)

    def __init__(self, makefiles, config, arch="x86_64"):
        self.makefiles = makefiles
        self.config = config
        self.arch_dir = ARCH_DIRS.get(arch)

    @cached_property
    def rules(self):
        """directory -> object name -> [(target, kind, option)]"""
        index = {}
        for directory, text in self.makefiles.items():
            objects = index.setdefault(directory, {})
            for target, kind, option, right in self.RULE.findall(text.replace("\\\n", " ")):
                for name in right.split("#")[0].split():
                    objects.setdefault(name, []).append((target, kind, option))
        return index

    @cached_property
    def shared(self):
        """[(start of a source path, start of the path it is also compiled under)]"""
        return [(source, f"{directory}/{target}") for directory, text in self.makefiles.items()
                for target, source in self.SHARED.findall(text)]

    def _object(self, directory, name, seen=(), options=None):
        """Set of 'n', 'y', '?' or module names. Empty when no rule mentions the object."""
        found = set()
        for target, kind, option in self.rules.get(directory, {}).get(name, []):
            value = self.config.get(option, "n") if option else ("m" if kind == "m" else "y")
            if options is not None and option:
                options.add(option)
            if value not in ("y", "m"):
                found.add("n")
            elif target in ("obj", "lib"):
                found.add("y" if value == "y" or name.endswith("/") else posixpath.basename(name)[:-2].replace("-", "_"))
            elif target not in seen:
                found |= self._object(directory, f"{target}.o", (*seen, target), options) or {"?"}
        return found

    def _locate(self, path):
        directory, _ = posixpath.split(path)
        while directory and directory not in self.makefiles:
            directory = posixpath.dirname(directory)
        inside = path[len(directory):].lstrip("/")
        return directory, posixpath.splitext(inside)[0] + ".o"

    def file_state(self, path, options=None):
        found = self._own_state(path, options)
        for source, target in self.shared:
            if path.startswith(source) and path.endswith(".c"):
                # only add where it is built: most files under `source` are not shared at all
                found = found | (self._own_state(target + path[len(source):], options) - {"n", "?"})
        return found

    def _own_state(self, path, options):
        parts = path.split("/")
        if parts[0] == "arch" and self.arch_dir and len(parts) > 2 and parts[1] != self.arch_dir:
            return {"n"}
        if not path.endswith((".c", ".S")):
            return {"?"}
        directory = posixpath.dirname(path)
        while directory:
            parent, name = posixpath.split(directory)
            if self._object(parent, f"{name}/", options=options) == {"n"}:
                return {"n"}
            directory = parent
        return self._object(*self._locate(path), options=options) or {"?"}

    def options(self, path):
        """CONFIG options that gate a file, for looking up Kconfig help."""
        found = set()
        self.file_state(path, found)
        return found


def classify(cve, host, build):
    """Return (state, module names) for one CVE."""
    if not in_range(cve["dyads"], host.version):
        return OUT_OF_RANGE, set()
    states = set().union(*(build.file_state(f) for f in cve["files"])) if cve["files"] else {"?"}
    modules = states - {"n", "y", "?"}
    if states == {"n"}:
        return NOT_BUILT, set()
    if "y" in states:
        return BUILTIN, modules
    if modules & host.modules:
        return LOADED, modules
    # a header has no build rule, but when the fix's own code is all in modules the header is used there
    unclear = [f for f in cve["files"] if not f.endswith(".h") and "?" in build.file_state(f)]
    if modules and not unclear:
        return NOT_LOADED, modules
    return UNKNOWN, modules


def rank_key(state, kev, epss, exposure):
    """Sort key, most urgent first. `exposure` is 0..1, how reachable the bug looks from its text."""
    return (not kev, state not in LIVE, -round(exposure, 1), -epss)


def parse_config(text):
    return dict(re.findall(r"^CONFIG_(\w+)=(.*)$", text, re.M))


def check_distro(os_release):
    fields = dict(re.findall(r'^(ID|ID_LIKE)="?([^"\n]*)', os_release, re.M))
    ids = {fields.get("ID", "")} | set(fields.get("ID_LIKE", "").split())
    # RHEL clones list fedora in ID_LIKE but do backport
    if "rhel" in ids or "centos" in ids or not ids & UPSTREAM_DISTROS:
        raise UnsupportedDistro(
            f"{fields.get('ID', 'this distro')} may backport fixes without changing the version number, "
            "so version checks would be wrong. Supported: " + ", ".join(sorted(UPSTREAM_DISTROS))
        )


def check_release(release):
    # 7.1-rc1 reads as 7.1, so fixes that landed later in 7.1 would look installed
    if re.search(r"[-.]rc\d", release):
        raise UnsupportedDistro(f"{release} is a release candidate, which may lack fixes counted as part of the final version")


def read_host():
    check_distro(Path("/etc/os-release").read_text())
    release = platform.release()
    check_release(release)
    config_gz = Path("/proc/config.gz")
    if config_gz.exists():
        config = gzip.decompress(config_gz.read_bytes()).decode()
    else:
        boot_config = Path(f"/boot/config-{release}")
        if not boot_config.exists():
            raise UnsupportedDistro(f"no build settings for this kernel in {config_gz} or {boot_config}")
        config = boot_config.read_text()
    version = parse_version(release)
    if version is None:
        raise ValueError(f"cannot read a kernel version from {release!r}")
    modules = {line.split()[0] for line in Path("/proc/modules").read_text().splitlines()}
    return Host(release, version, platform.machine(), parse_config(config), modules)
