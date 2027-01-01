import pytest

from kernwitness import filters as F

DYADS = [["5.19", "aaa", "6.6.79", "f1"], ["5.19", "aaa", "6.12.16", "f2"], ["5.19", "aaa", "6.14", "f3"]]


@pytest.mark.parametrize("kernel, affected", [
    ((5, 18), False),       # before the bug existed
    ((5, 19), True),        # the release that introduced it
    ((6, 6, 78), True),
    ((6, 6, 79), False),    # exact fix on a stable branch
    ((6, 12, 15), True),
    ((6, 12, 16), False),
    ((6, 13, 9), True),     # a fix on 6.12 does not cover 6.13
    ((6, 14), False),       # mainline fix
    ((7, 3, 6), False),     # and everything after it
])
def test_version_edges(kernel, affected):
    assert F.in_range(DYADS, kernel) is affected


def test_backported_bug_only_affects_its_branch():
    dyads = [["6.1.50", "bbb", "6.1.60", "f1"]]
    assert F.in_range(dyads, (6, 1, 55))
    assert not F.in_range(dyads, (6, 6, 1))


def test_every_introducing_commit_needs_its_own_fix():
    dyads = [["5.10", "aaa", "6.1", "f1"], ["6.2", "bbb", "0", "0"]]
    assert F.in_range(dyads, (6, 5))
    assert not F.in_range(dyads, (6, 1))


@pytest.mark.parametrize("dyads", [[], [["garbled"]], [["weird", "aaa", "0", "0"]]])
def test_unreadable_version_data_keeps_the_cve(dyads):
    assert F.in_range(dyads, (6, 6, 1))


MAKEFILES = {
    "": "obj-y += fs/ drivers/ net/\n",
    "fs": "obj-y += core.o\nobj-$(CONFIG_EXT4) += ext4/\nobj-$(CONFIG_OFF) += off/\n",
    "fs/ext4": "obj-$(CONFIG_EXT4) += ext4.o\next4-y := inode.o \\\n  super.o\next4-$(CONFIG_ACL) += acl.o\n",
    "fs/off": "obj-y += thing.o\n",
    "drivers": "obj-$(CONFIG_NIC) += my-nic.o\nobj-$(CONFIG_OFF) += dead.o\n",
}


@pytest.fixture
def build():
    return F.Build(MAKEFILES, {"EXT4": "y", "NIC": "m"}, "x86_64")


@pytest.mark.parametrize("path, state", [
    ("fs/core.c", {"y"}),
    ("fs/ext4/super.c", {"y"}),             # line continuation in a composite object
    ("fs/ext4/acl.c", {"n"}),               # optional part switched off
    ("fs/off/thing.c", {"n"}),              # whole directory switched off
    ("drivers/my-nic.c", {"my_nic"}),       # module names use underscores
    ("drivers/dead.c", {"n"}),
    ("arch/arm64/kvm/arm.c", {"n"}),        # another CPU architecture
    ("arch/x86/kvm/new.c", {"?"}),          # no rule found
    ("include/linux/fs.h", {"?"}),          # headers have no build rule
])
def test_file_state(build, path, state):
    assert build.file_state(path) == state


@pytest.mark.parametrize("config, modules, state, where", [
    ({"XE": "m", "XE_DISPLAY": "y"}, ["xe"], {"n", "xe"}, F.LOADED),             # the i915 driver is off, its file is in xe
    ({"I915": "m", "XE": "m", "XE_DISPLAY": "y"}, ["xe"], {"i915", "xe"}, F.LOADED),
    ({"I915": "m", "XE": "m"}, ["xe"], {"i915"}, F.NOT_LOADED),
    ({"XE_DISPLAY": "y"}, [], {"n"}, F.NOT_BUILT),
])
def test_file_shared_with_another_driver(config, modules, state, where):
    build = F.Build({
        "": "obj-y += gpu/\n",
        "gpu": "obj-$(CONFIG_I915) += i915/\nobj-$(CONFIG_XE) += xe/\n",
        "gpu/i915": "i915-y += display/dp.o display/crt.o\nobj-$(CONFIG_I915) += i915.o\n",
        "gpu/xe": "$(obj)/i915-display/%.o: $(srctree)/gpu/i915/display/%.c FORCE\n\t$(call cmd,cc)\n"
                  "xe-$(CONFIG_XE_DISPLAY) += \\\n\ti915-display/dp.o\nobj-$(CONFIG_XE) += xe.o\n",
    }, {"I915": "n", **config})
    assert build.file_state("gpu/i915/display/dp.c") == state
    assert F.classify(cve("gpu/i915/display/dp.c"), host(modules), build)[0] == where
    assert "xe" not in build.file_state("gpu/i915/display/crt.c")  # xe does not use this one


def host(modules=()):
    return F.Host("6.5.0", (6, 5, 0), "x86_64", {}, set(modules))


def cve(*files):
    return {"files": list(files), "dyads": [["5.10", "aaa", "0", "0"]]}


@pytest.mark.parametrize("files, modules, state", [
    (["drivers/dead.c"], [], F.NOT_BUILT),
    (["drivers/dead.c", "include/linux/fs.h"], [], F.UNKNOWN),  # one unknown file is enough to keep it
    (["drivers/dead.c", "fs/core.c"], [], F.BUILTIN),
    (["drivers/my-nic.c"], [], F.NOT_LOADED),
    (["drivers/my-nic.c", "include/linux/fs.h"], [], F.NOT_LOADED),
    (["drivers/my-nic.c", "arch/x86/kvm/new.c"], [], F.UNKNOWN),
    (["drivers/my-nic.c"], ["my_nic"], F.LOADED),
    ([], [], F.UNKNOWN),
])
def test_classify(build, files, modules, state):
    assert F.classify(cve(*files), host(modules), build)[0] == state


def test_rank_puts_exploited_then_live_first():
    keys = [F.rank_key(F.NOT_LOADED, True, 0, 0), F.rank_key(F.BUILTIN, False, 0.1, 1.0),
            F.rank_key(F.BUILTIN, False, 0.9, 0.3), F.rank_key(F.NOT_LOADED, False, 0.9, 1.0)]
    assert keys == sorted(keys)


@pytest.mark.parametrize("text, ok", [
    ("ID=omarchy\nID_LIKE=arch\n", True),
    ('ID=fedora\n', True),
    ('ID=ubuntu\nID_LIKE=debian\n', False),
    ('ID="rocky"\nID_LIKE="rhel centos fedora"\n', False),
])
def test_backporting_distros_are_refused(text, ok):
    if ok:
        F.check_distro(text)
    else:
        with pytest.raises(F.UnsupportedDistro):
            F.check_distro(text)


@pytest.mark.parametrize("release, ok", [
    ("7.1.0-rc1-1-mainline", False),
    ("7.1.0-0.rc3.20260101git.30.fc44", False),
    ("7.3.6-arch1-1", True),
    ("7.3.6-11-omarchy", True),
])
def test_release_candidates_are_refused(release, ok):
    if ok:
        F.check_release(release)
    else:
        with pytest.raises(F.UnsupportedDistro):
            F.check_release(release)
