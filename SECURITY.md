# Security

## Reporting a problem

Use **Report a vulnerability** on this repository's Security tab. Please don't open a public issue for it.

## What is trusted

| Input | Trusted? | What protects you |
|---|---|---|
| CVE text, patches | No | Fenced as data, invisible characters removed, HTML-escaped in the report |
| Model answers | No | Strict schema, quotes checked against the source, fixed list of probes, plain code decides |
| Kernel version ranges, kernel source, KEV, EPSS | Yes | Downloaded over HTTPS. Signatures are not checked |
| Probe scripts, kernmirror | Yes | Reviewed code. The model cannot change them |

## What an attacker who controls CVE text can do

- They can make the agents rate a CVE too low. It stays in the report. If the CVE record says anyone can reach it remotely, plain code keeps it at medium or higher and asks for a human check.
- They cannot mark a CVE "not affected", run a command, choose a file to read outside `/proc/sys`, or add a script to the report.

## Your data

- The model provider receives the CVE text, its patch, kernel docs, VM check results and any kernel setting the agents ask about.
- The API key is read from the environment and only sent over HTTPS (or to localhost). It is not passed to the VM tooling and not written to disk.
- `out/` describes your machine's weak spots. It is ignored by git. Think before sharing it.

## Known issue in a dependency

`pillow` 13.0.0 has CVE-2026-137940, a crash when doing integer maths on an untrusted image. No fixed version was available on 30 December 2026. `fastembed` installs pillow, but kernwitness never opens an image.
