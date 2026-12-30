"""Boot a kernel through kernmirror's MCP server and run one reviewed probe."""

import asyncio
import json
import os
import shutil
from pathlib import Path

from mcp import ClientSession, StdioServerParameters, stdio_client

PROBE_DIR = Path(__file__).parent / "probes"

# id -> (what the agent is told, syscalls kept as evidence)
PROBES = {
    "io_uring": ("an unprivileged user can create an io_uring instance", ["io_uring_setup"]),
    "userns": ("an unprivileged user can create a user namespace", ["unshare"]),
    "nf_tables": ("an unprivileged user can talk to nf_tables from a new user+net namespace", ["unshare", "socket", "sendto", "recvfrom"]),
    "bpf": ("an unprivileged user can load a BPF socket filter", ["bpf"]),
    "packet_socket": ("an unprivileged user can open AF_PACKET from a new user+net namespace", ["unshare", "socket"]),
    "overlayfs": ("an unprivileged user can mount overlayfs from a new user+mount namespace", ["unshare", "mount"]),
    "af_alg": ("an unprivileged user can bind an AF_ALG crypto socket", ["socket", "bind"]),
    "perf_event": ("an unprivileged user can open a perf event that includes kernel activity", ["perf_event_open"]),
    "vsock": ("an unprivileged user can open an AF_VSOCK socket", ["socket"]),
    "sctp": ("an unprivileged user can open an SCTP socket", ["socket"]),
}
VERDICTS = {0: "reachable", 1: "blocked"}


def format_event(event):
    """Shorten long arguments but always keep the result, which is the evidence."""
    args = event["args"] if len(event["args"]) <= 160 else event["args"][:160] + "..."
    return f"{event['syscall']}({args}) = {event['return']} {event.get('errno') or ''}".rstrip()


async def _trace(command, arguments, timeout):
    # no env: the MCP client then passes only PATH, HOME and the like, so API keys never reach the VM tooling
    server = StdioServerParameters(command=command, args=["mcp"])
    async with stdio_client(server) as (read, write), ClientSession(read, write) as session:
        await session.initialize()
        return await asyncio.wait_for(session.call_tool("trace_kernel", arguments), timeout + 30)


def run_probe(probe_id, kernel, timeout=60):
    """Return {probe, verdict, evidence}. The verdict is reachable, blocked or inconclusive."""
    if probe_id not in PROBES:
        raise ValueError(f"unknown probe {probe_id!r}")
    command = os.environ.get("KERNMIRROR") or shutil.which("kernmirror")
    if command is None:
        raise FileNotFoundError("kernmirror not found; install it or set KERNMIRROR to its path")
    meaning, syscalls = PROBES[probe_id]
    arguments = {
        "kernel": str(kernel), "workload": str(PROBE_DIR / f"{probe_id}.sh"),
        "syscalls": syscalls, "timeout": timeout,
    }
    result = asyncio.run(_trace(command, arguments, timeout))
    text = result.content[0].text
    if getattr(result, "is_error", False) or getattr(result, "isError", False):
        return {"probe": probe_id, "meaning": meaning, "verdict": "inconclusive", "evidence": [text[:500]]}
    trace = json.loads(text)
    evidence = [format_event(e) for e in trace["events"]]
    # a probe that left no trace of its own syscall proves nothing
    verdict = VERDICTS.get(trace["exit_code"], "inconclusive") if evidence else "inconclusive"
    return {"probe": probe_id, "meaning": meaning, "verdict": verdict, "evidence": evidence[-6:]}
