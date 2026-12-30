# 90-second demo

Before you start: finish one scan with an API key, keep `out/report.html` open, and have a terminal ready.

| Time | Show | Say |
|---|---|---|
| 0:00 | Report heading | "The Linux kernel has over 22,000 published CVEs. A scanner can't tell you which ones matter on this laptop." |
| 0:10 | `uv run kernwitness scan` starting | "This reads my kernel's version, build config and loaded modules." |
| 0:20 | The "How the list was narrowed" table | "Plain code cuts the list to about 1,700 that could apply, then ranks them. No AI is allowed to rule anything out." |
| 0:35 | Open a CVE that has a VM check | "Two agents investigate the top ones. One makes the case, the other attacks it. Every quote is checked against the source." |
| 0:50 | The VM check evidence | "Then it boots my actual kernel in a VM and tries to open that interface as a normal user. This line is the kernel's own answer." |
| 1:05 | `evals/injections.json` | "CVE text comes from strangers, so I attacked my own agents with 20 prompt injections." State your measured result. |
| 1:20 | README results table | "Every number here can be reproduced with one command." |

## Questions to be ready for

- **Why not let the AI dismiss CVEs?** A wrong dismissal hides a real bug, and CVE text can be written by an attacker.
- **What if a probe says "blocked"?** It lowers nothing automatically. The VM is not the whole machine.
- **How do you know the filters are right?** Two independent checks: 109,880 version comparisons and every module the distro ships.
- **What was the hardest bug?** strace pads short lines with spaces, so kernmirror was silently dropping short syscalls. A probe with no evidence exposed it.
- **What would you do next?** Detect distro backports, so it can support Ubuntu and Debian.
