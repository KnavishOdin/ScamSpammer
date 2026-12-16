# ScamSpammer

A **defensive** toolkit for people who receive scam "downloaders" and infostealers and
want to (1) see exactly what a sample does, (2) make sure anything it steals is fake and
traceable, and (3) get the operator's infrastructure taken down by reporting it.

Despite the name, **ScamSpammer does not spam anyone.** See
[What this tool will not do](#what-this-tool-will-not-do).

| Part | What it does | Module |
|---|---|---|
| Sandbox runner | Detonates a sample **once** in a disposable, network-isolated container or VM, logs DNS lookups, network connections, file writes, registry changes and processes, then destroys the environment. | `scamspammer.sandbox` |
| Honeytoken generator | Plants one realistic, fake victim profile (browser logins and cookies, documents, a crypto wallet) where stealers look for loot. Every value is tagged with a per-run canary ID. | `scamspammer.honeytokens` |
| IOC extractor | Pulls C2 domains, IPs, URLs, wallet addresses, Telegram bot tokens, Discord webhooks and hashes out of the sample and the run, and exports JSON, CSV or STIX 2.1 for abuse reports. | `scamspammer.ioc` |

## What this tool will not do

ScamSpammer **will not** run a sample repeatedly, or otherwise send large volumes of fake
data, to a scammer's collection server ("flooding" or "poisoning at scale"). However good
the intent, pointed at third-party infrastructure that is a denial-of-service attack. It
can be illegal (for example under the US CFAA or the UK Computer Misuse Act), it often
lands on shared hosting, hijacked sites or innocent victims' machines rather than the
scammer, and it destroys the evidence that hosts and law enforcement need.

The code enforces this:

- **One detonation per sample.** The detonation ledger (`scamspammer/ledger.py`) refuses
  a second run of the same SHA-256. The only exception is a run that failed *before* the
  sample started. There is no `--force` or `--count` option, by design.
- **No internet egress.** The only network mode is `sinkhole`. The container backend uses
  a Docker `--internal` network and checks that it is internal before starting; the VM
  backend refuses a libvirt network that has a `<forward>` element. All DNS resolves to
  the sinkhole, which records traffic and never forwards it.
- **One decoy set per run,** capped in size. There is no batch generator.

Pull requests that add looping, flooding, live egress to attacker infrastructure, or
"retaliation" features will not be accepted. The effective response is reporting:
see [Reporting](#reporting-the-infrastructure).

## Safety first

Read [docs/SAFETY.md](docs/SAFETY.md) before handling a live sample. In short:

- Run ScamSpammer on a **dedicated, disposable analysis machine** (or a VM nested in
  one), never on your everyday computer or a machine with real credentials on it.
- Keep samples in the quarantine. `scamspammer ingest` stores them read-only, with no
  execute bit and a defanged name. Never double-click or `chmod +x` a sample yourself.
- Use the **VM backend** for Windows samples and anything you think may try to escape a
  container. The container backend shares the host kernel.

## Install

```sh
python -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'
make images        # builds the sinkhole and Linux detonator images (needs Docker)
make test
```

Requires Python 3.10+. The core package has no third-party dependencies.

## Usage

```sh
# 1. Quarantine a sample. This hashes and stores it; it never runs it.
scamspammer ingest ~/Downloads/Invoice_2026.pdf.exe

# 2. Optional: static IOCs from the sample's strings, without running anything.
scamspammer static <sha256> --format csv

# 3. Detonate it once. Linux samples: --backend docker. Windows samples: --backend vm.
scamspammer detonate <sha256> --backend vm --vm-domain win10-analysis \
    --vm-sinkhole-dir /srv/sinkhole --canary-domain canary.yourdomain.example

# 4. Export IOCs for reporting.
scamspammer iocs workspace/runs/<run-id> --format stix --out iocs.stix.json
```

Try the whole pipeline first with the harmless mock stealer in
[`examples/mock_stealer.sh`](examples/mock_stealer.sh). It reads the decoy browser
profile and "uploads" it to fictional hosts, so you can confirm DNS capture, TLS
interception, exfil detection and IOC export all work before using a real sample.

### What a run produces

`workspace/runs/<run-id>/` contains:

- `report.json`: sample hashes and a summary (DNS queries, network targets, processes,
  files written, registry changes, which honeytokens were exfiltrated)
- `events.jsonl`: every normalised behaviour event
- `sinkhole/sinkhole.jsonl` and `sinkhole/captures/*.bin`: DNS queries, connections
  (with TLS SNI) and the raw bytes the sample sent
- `victim_home/` and `victim_home.honeytokens.json`: the decoy profile and its manifest
  (the manifest is never copied into the sandbox)
- backend-specific raw logs (`detonator/strace.log`, `docker_diff.txt`, `sysmon.jsonl`)

## How the honeytokens work

Each run gets a fresh decoy persona whose emails are on **your** canary domain
(`--canary-domain`; use a domain you control with catch-all mail so you see any use).
Credentials, cookies, a Chromium-format `Login Data` / `Cookies` SQLite pair, an
Electrum-style wallet file and "passwords.txt"-type documents are planted where
stealers look. The sinkhole capture is then searched for every decoy value, which proves
in the report exactly what the sample stole and which host received it.

Decoy wallet seeds use a non-BIP39 word list and the decoy address has an invalid
checksum, so neither can ever control or receive real funds.

## Reporting the infrastructure

The IOC export is the point of the exercise. Useful places to send it:

- **Domains:** the registrar's abuse contact (find it with RDAP/WHOIS) and the hosting
  provider; ICANN's registrar abuse process if they don't act.
- **IPs:** the abuse contact for the network (RDAP lookup on the IP).
- **Telegram bot tokens / Discord webhooks:** Telegram (`abuse@telegram.org`) and Discord
  Trust & Safety. Stealer exfil channels get shut down quickly when reported.
- **Wallets:** the exchange the address deposits to, if known, and chain-analysis tips.
- **Shared intel:** URLhaus / MalwareBazaar (abuse.ch), and your national CERT or
  fraud-reporting service (e.g. IC3 in the US, Action Fraud in the UK).

Indicators in the CSV and JSON exports come with defanged forms to paste into emails.

## Known limitations

- The container backend only runs Linux samples (ELF, scripts). Most scam downloaders
  are Windows PE files and need the VM backend ([docs/vm-setup.md](docs/vm-setup.md)),
  which is **experimental** and has not yet been run against a live Windows guest.
- TLS is intercepted with a self-signed certificate. Samples that verify certificates
  (including many .NET stealers) will fail the handshake; you still get the SNI name and
  the DNS query, but not the payload.
- Connections to hard-coded IPs (no DNS) are recorded from strace/Sysmon but are not
  answered by the sinkhole in the container backend.
- Decoy Chromium passwords are stored unencrypted; a careful stealer may notice that
  real Chromium encrypts them.
- Evasive samples that detect sandboxes or sleep past the timeout may show nothing.

## Layout

```
src/scamspammer/
  sample.py            quarantine: hashing, type sniffing, read-only storage
  ledger.py            one-detonation-per-sample enforcement
  honeytokens/         decoy profile generator
  sandbox/
    runner.py          orchestrates one detonation and writes report.json
    docker_backend.py  internal-network container backend (Linux samples)
    vm_backend.py      libvirt/QEMU backend (Windows samples, experimental)
    sinkhole.py        stdlib DNS + TCP/TLS sinkhole that runs in the sinkhole container
    events.py          parsers for strace, sinkhole, docker diff and Sysmon output
  ioc/                 IOC extraction and JSON/CSV/STIX export
docker/                sinkhole and detonator images
examples/              harmless mock stealer for end-to-end testing
```
