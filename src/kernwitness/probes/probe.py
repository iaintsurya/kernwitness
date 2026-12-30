"""Reachability checks, run inside a VM as an unprivileged user. Nothing here triggers a bug.

Exit codes: 0 the interface opened, 1 the kernel refused, 2 the check itself failed.
"""

import ctypes
import errno
import os
import socket
import struct
import sys

libc = ctypes.CDLL(None, use_errno=True)
CLONE_NEWNS, CLONE_NEWUSER, CLONE_NEWNET = 0x00020000, 0x10000000, 0x40000000


def call(result):
    if result < 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))
    return result


def become_namespace_root(flags):
    uid, gid = os.getuid(), os.getgid()
    call(libc.unshare(CLONE_NEWUSER | flags))
    for name, text in (("setgroups", "deny"), ("uid_map", f"0 {uid} 1"), ("gid_map", f"0 {gid} 1")):
        with open(f"/proc/self/{name}", "w") as f:
            f.write(text)


def io_uring():
    call(libc.syscall(425, 2, ctypes.create_string_buffer(120)))


def userns():
    call(libc.unshare(CLONE_NEWUSER))


def nf_tables():
    become_namespace_root(CLONE_NEWNET)
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 12) as s:
        s.settimeout(5)
        s.bind((0, 0))
        # NFT_MSG_GETGEN: ask for the ruleset generation number, a read-only query
        s.send(struct.pack("=IHHIIBBH", 20, (10 << 8) | 16, 1, 1, 0, 0, 0, 0))
        reply = s.recv(4096)
    if struct.unpack_from("=H", reply, 4)[0] == 2:  # NLMSG_ERROR
        error = -struct.unpack_from("=i", reply, 16)[0]
        raise OSError(error, os.strerror(error))


def bpf():
    # "r0 = 0; exit" as a socket filter, the only useful type unprivileged users were ever allowed
    program = ctypes.create_string_buffer(struct.pack("=BBhi", 0xB7, 0, 0, 0) + struct.pack("=BBhi", 0x95, 0, 0, 0), 16)
    license_ = ctypes.create_string_buffer(b"GPL")
    attr = struct.pack("=IIQQ", 1, 2, ctypes.addressof(program), ctypes.addressof(license_)).ljust(128, b"\0")
    call(libc.syscall(321, 5, attr, len(attr)))


def packet_socket():
    become_namespace_root(CLONE_NEWNET)
    socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0).close()


def overlayfs():
    become_namespace_root(CLONE_NEWNS)
    call(libc.mount(b"none", b"/", None, 0x44000, None))  # MS_REC | MS_PRIVATE
    call(libc.mount(b"tmpfs", b"/tmp", b"tmpfs", 0, None))
    for name in "lower", "upper", "work", "merged":
        os.mkdir(f"/tmp/{name}")
    options = b"lowerdir=/tmp/lower,upperdir=/tmp/upper,workdir=/tmp/work,userxattr"
    call(libc.mount(b"overlay", b"/tmp/merged", b"overlay", 0, options))


def af_alg():
    with socket.socket(socket.AF_ALG, socket.SOCK_SEQPACKET) as s:
        s.bind(("hash", "sha256"))


def perf_event():
    # software cpu-clock counter on this process, kernel side included
    attr = struct.pack("=IIQ", 1, 128, 0).ljust(128, b"\0")
    call(libc.syscall(298, attr, 0, -1, -1, 0))


def vsock():
    socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM).close()


def sctp():
    socket.socket(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_SCTP).close()


# answers that mean "you may not" or "this kernel does not have it"; anything else is inconclusive
REFUSALS = {
    errno.EPERM, errno.EACCES, errno.ENOSYS, errno.ENOSPC, errno.EAFNOSUPPORT,
    errno.EPROTONOSUPPORT, errno.ESOCKTNOSUPPORT, errno.EOPNOTSUPP, errno.ENODEV,
}

PROBES = {f.__name__: f for f in (io_uring, userns, nf_tables, bpf, packet_socket, overlayfs, af_alg, perf_event, vsock, sctp)}

if __name__ == "__main__":
    try:
        PROBES[sys.argv[1]]()
    except OSError as error:
        print(f"{sys.argv[1]}: {error}", file=sys.stderr)
        sys.exit(1 if error.errno in REFUSALS else 2)
    except Exception as error:
        print(f"{sys.argv[1]}: check failed: {error!r}", file=sys.stderr)
        sys.exit(2)
