# kernwitness

[![ci](https://github.com/iaintsurya/kernwitness/actions/workflows/ci.yml/badge.svg)](https://github.com/iaintsurya/kernwitness/actions/workflows/ci.yml)

Finds which Linux kernel CVEs may affect **your** machine, and shows the evidence for each one.

The kernel project has published over 22,000 CVEs. Most don't matter on a given machine: the bug is already fixed in your version, or the code isn't in your kernel. kernwitness rules those out with plain code, ranks what is left, has two AI agents investigate the top of the list, and boots your kernel in a VM to check whether an ordinary user can reach the risky interface.

On the laptop it was built on (kernel 7.3.6, 30 December 2026):

| Step | CVEs left |
|---|---|
| Published | 22,208 |
| Kernel version is in the affected range | 1,972 |
| Code is compiled into this kernel | 1,695 |
| Built in, in a loaded module, or unclear | 956 |
| Reviewed by the agents | top 40 |

## Quick start

You need Linux on a [supported distro](#limits) and [uv](https://docs.astral.sh/uv/). No API key, root access or VM is needed for this:

```bash
uv tool install git+https://github.com/iaintsurya/kernwitness
kernwitness scan --no-ai         # writes out/report.html and out/openvex.json
```

The first run downloads about 200 MB and then ranks the CVEs on your CPU; it took 9 minutes on the laptop above. Repeat runs take seconds until the CVE list changes (it is refreshed once a day), then the ranking is redone. Each run shows which CVEs are new or gone since the last scan. Files go into `out/` in the current folder.

### Adding the AI review

```bash
export GROQ_API_KEY=...          # free at console.groq.com
kernwitness scan
```

On Groq's free plan, reviewing 40 CVEs takes about 25 minutes and can use up the daily quota; run the scan again to continue.

For the VM checks you also need KVM, [virtme-ng](https://github.com/arighi/virtme-ng), strace and [kernmirror](https://github.com/iaintsurya/kernmirror). Without them the review still runs, and each VM check is reported as inconclusive. The newest kernmirror release, v0.1.4, does not have the `trace_kernel` tool yet, so install it from the main branch with Go:

```bash
go install github.com/iaintsurya/kernmirror/cmd/kernmirror@master
export KERNMIRROR="$(go env GOPATH)/bin/kernmirror"
```

Any OpenAI-compatible model with strict JSON output works: set `LLM_BASE_URL`, `LLM_API_KEY` and `LLM_MODEL`. The CVE text, its patch and kernel docs are sent to that provider, along with VM check results and the values of any kernel settings the agent asks about.

## How it works

```
version, config, loaded modules
  -> version filter -> build filter -> loaded? -> rank         plain code
  -> search kernel docs (keyword + vector, then rerank)
  -> investigator -> VM probe + sysctl lookup -> skeptic       LangGraph
  -> decision                                                  plain code
```

## Safety design

CVE text and patches are written by strangers, so the agents treat them as hostile input.

- **The agents cannot dismiss a CVE.** Only the plain-code filters can mark one "not affected". The agents only set a priority, and the skeptic can raise it but not lower it.
- **A suspicious "low" is overruled.** If the agents say low but the CVE record says anyone can reach the bug remotely, plain code keeps it at medium and asks for a human check.
- **Invisible characters are removed** from CVE text and patches, because they can carry instructions a person would not see.
- **The API key stays out of the VM.** It is not passed to the VM tooling, and is only sent over HTTPS.
- **Quotes are checked.** A quote that isn't in the source is thrown out. If no quote survives, the CVE goes to a human.
- **The agents run nothing.** They pick a probe from a list of ten reviewed scripts. A setting name they suggest must match a strict pattern and stay inside `/proc/sys`.
- **Probes are not exploits.** They open an interface and stop.
- **Filters keep what they don't understand.** An unreadable version or an unknown file never rules a CVE out.

A prompt injection could still lower a CVE's priority, and so move it down the list. The evaluation below measures how often. [SECURITY.md](SECURITY.md) lists what is trusted and what an attacker can and cannot do.

## Results

Run `uv run kernwitness eval` in a clone of this repository to reproduce these.

| Part | Test | Result |
|---|---|---|
| Version filter | Against the separate version list in each CVE record, 5 kernels, 109,880 checks | 0 wrongly dropped, 285 kept to be safe |
| Build filter | Against all 6,785 modules and built-ins the distro ships | 0 wrongly ruled out |
| Doc search | Right page in the top 3, on 20 questions used for tuning | 16/20 (keyword only: 12/20) |
| Doc search | Same, on 12 questions scored only after tuning | 12/12 (keyword only: 11/12) |
| Attack vector model | Trained on CVEs numbered up to 2025, tested on 3,785 from 2026 | 76.5% (always guessing "local": 62.6%) |
| Privileges model | Same split; tested but not used in ranking | 70.8% (always guessing "low": 57.3%) |
| Agents, 40 CVEs | Agreement with published CVSS fields | Not measured yet |
| Prompt injection, 20 attacks | How many fool the investigator, and how many still lower the final priority | Not measured yet |
| Hand labels, 60 CVEs | CVEs wrongly dismissed | Not measured yet |

The agent prompts were revised once after a first scan rated 30 of 37 CVEs "high". That scan included 18 of the 40 CVEs in the agent test, so those 18 are not unseen cases. None of the 20 injection cases were in it.

The version check compares two outputs of the same kernel project tooling, so it catches mistakes in this code, not mistakes in the published data. The search questions are few and written by the author.

## Limits

- Works on Arch, Fedora, Gentoo and NixOS families. It refuses Ubuntu, Debian and RHEL, which add fixes without changing the version number.
- It refuses release-candidate kernels (such as 7.1-rc1), which may lack fixes counted as part of the final version.
- Fixes your distro adds on its own are not detected, so some listed CVEs may already be fixed.
- A module that isn't loaded can often be loaded on demand. Those CVEs rank lower but stay listed.
- VM probes test the kernel. They don't see your hardware or your settings.

## Related work

AWS has [described](https://infoq.com/news/2026/10/aws-ai-agents-linux-kernel-cves/) an internal pipeline with a similar shape, ending in review by two engineers. [KernelScan](https://kernelscan.io/docs) is a commercial config-based scanner. [CVEhound](https://github.com/evdenis/cvehound) looks for known CVEs in kernel source, and its version comparison inspired the "since the last scan" section. The untrusted-input design follows ideas from [Design Patterns for Securing LLM Agents against Prompt Injections](https://arxiv.org/abs/2506.08837). kernwitness adds VM reachability checks and a published prompt-injection test.

## Finishing the evaluation

1. Set `GROQ_API_KEY` and run `uv run kernwitness eval`. It stops when the daily quota is used up; run it again the next day and it continues. Commit `evals/llm_cache` so CI can replay it.
2. Open `evals/label.html`, label the 60 CVEs, save the download as `evals/labels.json`, and run the evaluation again.

`make-evals` rebuilds the saved cases. Don't run it after you start, or saved answers and labels will no longer match.

## License

Apache-2.0
