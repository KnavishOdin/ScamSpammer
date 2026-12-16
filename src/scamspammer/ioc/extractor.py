"""IOC extraction from static sample strings and dynamic run artifacts.

Reads files as bytes only. Nothing here executes or imports anything from a sample.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path

from ..sandbox.events import read_events

# ------------------------------------------------------------------ patterns

_TLDS = (
    "com|net|org|info|biz|io|co|ru|su|cn|xyz|top|club|online|site|live|shop|store|app|dev|cc|tk|ml|ga|cf|gq|"
    "pw|ws|me|tv|to|in|us|uk|de|fr|nl|br|ua|kz|by|ir|tr|vn|id|pk|ng|link|click|digital|space|fun|icu|buzz|"
    "monster|rest|cyou|sbs|cfd|lol|quest|bond|best|work|world|today|life|tech|pro|cloud|host|website|onion"
)
DOMAIN_RE = re.compile(rf"\b((?:[a-z0-9](?:[a-z0-9-]{{0,61}}[a-z0-9])?\.)+(?:{_TLDS}))\b", re.I)
URL_RE = re.compile(r"\b(?:https?|ftp|wss?)://[^\s\"'<>\\^`{|}\x00-\x1f]{3,2000}", re.I)
IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
EMAIL_RE = re.compile(r"\b[a-z0-9._%+-]{1,64}@(?:[a-z0-9-]+\.)+[a-z]{2,24}\b", re.I)
BTC_LEGACY_RE = re.compile(r"\b[13][1-9A-HJ-NP-Za-km-z]{25,34}\b")
BTC_BECH32_RE = re.compile(r"\bbc1[02-9ac-hj-np-z]{11,71}\b")
ETH_RE = re.compile(r"\b0x[a-fA-F0-9]{40}\b")
TRON_RE = re.compile(r"\bT[1-9A-HJ-NP-Za-km-z]{33}\b")
XMR_RE = re.compile(r"\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b")
# Exfil channels infostealers love. Reporting these to the platform gets them shut down.
TELEGRAM_BOT_RE = re.compile(r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b")
DISCORD_WEBHOOK_RE = re.compile(r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+")
HASH_RES = {
    "sha256": re.compile(r"\b[a-fA-F0-9]{64}\b"),
    "sha1": re.compile(r"\b[a-fA-F0-9]{40}\b"),
    "md5": re.compile(r"\b[a-fA-F0-9]{32}\b"),
}

# Infrastructure that nearly every sample touches and that is not the operator's.
BENIGN_DOMAINS = {
    "microsoft.com", "windows.com", "windowsupdate.com", "live.com", "msftncsi.com", "office.com",
    "google.com", "gstatic.com", "googleapis.com", "apple.com", "icloud.com", "mozilla.org",
    "digicert.com", "verisign.com", "symantec.com", "sectigo.com", "usertrust.com", "globalsign.com",
    "letsencrypt.org", "w3.org", "xmlsoap.org", "openxmlformats.org", "schemas.microsoft.com",
    "example.com", "example.net", "example.org", "localhost", "debian.org", "ubuntu.com",
    # Abused platforms: the specific webhook / bot token is the reportable IOC, not the platform.
    "discord.com", "discordapp.com", "telegram.org",
}
# Files that look like domains (e.g. "kernel32.dll" matches nothing, but "setup.exe.com" might).
_FILE_EXT_TLDS = {"exe", "dll", "sys", "bat", "ps1", "vbs", "js", "py", "so"}

_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _b58check(addr: str) -> bool:
    n = 0
    for ch in addr:
        n = n * 58 + _B58.index(ch)
    raw = n.to_bytes(25, "big") if n.bit_length() <= 200 else b""
    if len(raw) != 25:
        return False
    return hashlib.sha256(hashlib.sha256(raw[:-4]).digest()).digest()[:4] == raw[-4:]


def _bech32_ok(addr: str) -> bool:
    hrp, data = addr[:2], addr[3:]
    gen = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    values = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp] + [_BECH32.index(c) for c in data]
    chk = 1
    for v in values:
        top = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            chk ^= gen[i] if (top >> i) & 1 else 0
    return chk in (1, 0x2BC830A3)  # bech32 or bech32m


def refang(text: str) -> str:
    return (text.replace("[.]", ".").replace("(.)", ".").replace("[dot]", ".")
            .replace("hxxp", "http").replace("[:]", ":").replace("[@]", "@"))


def defang(value: str) -> str:
    return value.replace("http", "hxxp").replace(".", "[.]")


@dataclass
class IOC:
    type: str      # domain, ipv4, url, email, btc, eth, trx, xmr, telegram_bot, discord_webhook, md5, sha1, sha256
    value: str
    sources: set[str] = field(default_factory=set)
    context: list[str] = field(default_factory=list)  # e.g. "dns query", "honeytoken exfil target"

    def to_dict(self) -> dict:
        d = asdict(self)
        d["sources"] = sorted(self.sources)
        d["defanged"] = defang(self.value) if self.type in ("domain", "url", "ipv4", "email") else self.value
        return d


class IOCSet:
    def __init__(self) -> None:
        self._items: dict[tuple[str, str], IOC] = {}

    def add(self, type_: str, value: str, source: str, context: str | None = None) -> None:
        key = (type_, value.lower() if type_ in ("domain", "email", "md5", "sha1", "sha256") else value)
        ioc = self._items.setdefault(key, IOC(type_, key[1]))
        ioc.sources.add(source)
        if context and context not in ioc.context:
            ioc.context.append(context)

    def merge(self, other: "IOCSet") -> "IOCSet":
        for ioc in other:
            for s in ioc.sources:
                for c in ioc.context or [None]:
                    self.add(ioc.type, ioc.value, s, c)
        return self

    def __iter__(self):
        return iter(sorted(self._items.values(), key=lambda i: (i.type, i.value)))

    def __len__(self) -> int:
        return len(self._items)


def _is_public_ip(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.is_global


def _benign_domain(d: str) -> bool:
    d = d.lower().rstrip(".")
    if d.rsplit(".", 1)[-1] in _FILE_EXT_TLDS:
        return True
    return any(d == b or d.endswith("." + b) for b in BENIGN_DOMAINS)


def extract_from_text(text: str, source: str, *, exclude: set[str] | None = None,
                      include_hashes: bool = False) -> IOCSet:
    exclude = {e.lower() for e in (exclude or set())}
    text = refang(text)
    out = IOCSet()

    def ok(v: str) -> bool:
        return v.lower() not in exclude

    for m in DISCORD_WEBHOOK_RE.findall(text):
        out.add("discord_webhook", m, source, "exfil channel")
    for m in TELEGRAM_BOT_RE.findall(text):
        out.add("telegram_bot", m, source, "exfil channel")
    for m in URL_RE.findall(text):
        url = m.rstrip(".,);]")
        if ok(url) and not DISCORD_WEBHOOK_RE.match(url):
            host = re.sub(r"^[a-z]+://", "", url, flags=re.I).split("/")[0].split(":")[0]
            if not _benign_domain(host):
                out.add("url", url, source)
    for m in EMAIL_RE.findall(text):
        if ok(m) and not _benign_domain(m.split("@", 1)[1]):
            out.add("email", m, source)
    email_hosts = {e.split("@", 1)[1].lower() for e in EMAIL_RE.findall(text)}
    for m in DOMAIN_RE.findall(text):
        d = m.lower()
        if ok(d) and not _benign_domain(d) and d not in email_hosts:
            out.add("domain", d, source)
    for m in IPV4_RE.findall(text):
        if ok(m) and _is_public_ip(m):
            out.add("ipv4", m, source)
    for m in BTC_LEGACY_RE.findall(text):
        if ok(m) and _b58check(m):
            out.add("btc", m, source, "possible operator wallet")
    for m in BTC_BECH32_RE.findall(text):
        if ok(m) and _bech32_ok(m):
            out.add("btc", m, source, "possible operator wallet")
    for m in ETH_RE.findall(text):
        if ok(m):
            out.add("eth", m, source, "possible operator wallet")
    for m in TRON_RE.findall(text):
        if ok(m) and _b58check(m):
            out.add("trx", m, source, "possible operator wallet")
    for m in XMR_RE.findall(text):
        if ok(m):
            out.add("xmr", m, source, "possible operator wallet")
    if include_hashes:
        seen: set[str] = set()
        for name in ("sha256", "sha1", "md5"):
            for m in HASH_RES[name].findall(text):
                if m.lower() not in seen and ok(m):
                    seen.add(m.lower())
                    out.add(name, m, source, "hash referenced by sample")
    return out


def strings(data: bytes, min_len: int = 5) -> str:
    """ASCII and UTF-16LE strings, like the `strings` utility. Static only."""
    ascii_ = re.findall(rb"[\x20-\x7e]{%d,}" % min_len, data)
    wide = re.findall(rb"(?:[\x20-\x7e]\x00){%d,}" % min_len, data)
    parts = [s.decode("ascii") for s in ascii_] + [w.decode("utf-16le") for w in wide]
    return "\n".join(parts)


def extract_from_sample(path: Path | str) -> IOCSet:
    """Static extraction: the sample's own hashes plus indicators in its strings."""
    from ..sample import hash_file

    path = Path(path)
    out = IOCSet()
    for name, value in hash_file(path).items():
        out.add(name, value, "sample", "sample file hash")
    out.merge(extract_from_text(strings(path.read_bytes()), "static-strings"))
    return out


def extract_from_run(run_dir: Path | str) -> IOCSet:
    """Dynamic extraction from a run directory produced by ``sandbox.detonate``."""
    run_dir = Path(run_dir)
    out = IOCSet()
    exclude: set[str] = set()
    manifest = run_dir / "victim_home.honeytokens.json"
    if manifest.exists():
        m = json.loads(manifest.read_text())
        exclude |= set(m.get("markers", []))
        exclude |= {c["url"] for c in m.get("credentials", [])}
        exclude.add(m.get("wallet", {}).get("address", ""))
        exclude.add(m.get("canary_domain", ""))
    report = run_dir / "report.json"
    if report.exists():
        s = json.loads(report.read_text())["sample"]
        for name in ("sha256", "sha1", "md5"):
            out.add(name, s[name], "sample", "sample file hash")

    events = read_events(run_dir / "events.jsonl")
    exfil_targets = set()
    for e in events:
        if e.kind == "dns":
            d = e.target.lower().rstrip(".")
            if d and not _benign_domain(d) and "." in d:
                out.add("domain", d, "dns", "dns query during detonation")
        elif e.kind == "network":
            host = e.detail.get("sni") or e.detail.get("http_host") or e.detail.get("hostname")
            if host:
                host = host.split(":")[0].lower()
                if not _benign_domain(host):
                    out.add("domain", host, "network", "contacted during detonation")
            ip = e.detail.get("ip") or e.detail.get("DestinationIp")
            if ip and _is_public_ip(ip):
                out.add("ipv4", ip, "network", "contacted during detonation")
            line = e.detail.get("http_request_line")
            if line and host:
                parts = line.split(" ")
                if len(parts) >= 2 and parts[1].startswith("/"):
                    out.add("url", f"http://{host}{parts[1]}", "network", "http request during detonation")
        elif e.kind == "exfil":
            exfil_targets.add(e.target)

    # Mark which hosts received honeytokens: the strongest evidence for an abuse report.
    sink_log = run_dir / "sinkhole" / "sinkhole.jsonl"
    if sink_log.exists() and exfil_targets:
        for line in sink_log.read_text().splitlines():
            rec = json.loads(line) if line.strip() else {}
            if rec.get("capture") in exfil_targets:
                host = (rec.get("sni") or rec.get("http_host") or "").split(":")[0].lower()
                if host:
                    out.add("domain", host, "exfil", "received stolen honeytoken data")

    captures = run_dir / "sinkhole" / "captures"
    if captures.is_dir():
        for f in sorted(captures.glob("*.bin")):
            text = f.read_bytes().decode("latin-1")
            out.merge(extract_from_text(text, "sinkhole-capture", exclude=exclude))
    return out
