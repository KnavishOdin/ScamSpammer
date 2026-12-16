# Handling live samples safely

ScamSpammer reduces risk but cannot remove it. Treat every sample as able to steal
from, encrypt or spread from whatever machine it touches.

## The analysis host

- Use a dedicated machine or a VM that holds nothing you care about: no password
  manager, no browser logged in to real accounts, no SSH keys, no cloud credentials,
  no synced folders.
- Keep it patched. Container isolation depends on the host kernel.
- Keep it off networks with other devices you care about (a separate VLAN or a
  dedicated cloud instance).
- Snapshot it, and restore the snapshot if anything looks wrong.

## Getting samples onto it

- Transfer samples inside a password-protected archive (the convention is the
  password `infected`) so that antivirus and mail filters don't act on them in transit,
  and so that nothing auto-opens them.
- Extract directly into `scamspammer ingest`. Don't extract to your desktop.
- Never rename a sample to give it an executable extension, never `chmod +x` it, and
  never open it with anything other than ScamSpammer or a static analysis tool.

## During analysis

- Use the VM backend for Windows samples. Use the container backend only for Linux
  samples on a disposable host.
- Do not change the network mode or disable the internal-network / isolated-network
  checks. If a check fails, fix the environment; don't work around it.
- Don't keep or reuse a sandbox after a run. Both backends destroy or revert it.

## Afterwards

- Treat run artifacts (`sinkhole/captures`, logs) as potentially hostile data too; they
  may contain second-stage payloads. Don't open captures in tools that render or execute
  content.
- Share indicators, not samples, unless sending to a platform built for samples
  (e.g. MalwareBazaar) or to a responder who asked for them.
- Report what you find. See README "Reporting the infrastructure".

## Legal

Analysing malware you received is lawful in most places, but laws differ. Never
interact with attacker infrastructure beyond what a single sandboxed run does on its
own, never attempt to access an attacker's servers or accounts, and never send
traffic at them in volume. If you're unsure, report to your CERT or law enforcement
and let them act.
