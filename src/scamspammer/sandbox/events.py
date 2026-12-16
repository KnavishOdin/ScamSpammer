"""Normalised behaviour events and parsers for each collector's raw output."""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path

KINDS = ("process", "file", "network", "dns", "registry", "exfil")


@dataclass
class BehaviorEvent:
    kind: str
    action: str
    target: str
    source: str
    ts: str = ""
    detail: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


# --------------------------------------------------------------------- strace

_STRACE_LINE = re.compile(r"^(?P<pid>\d+)\s+(?P<ts>[\d:.]+)\s+(?P<call>\w+)\((?P<args>.*)$")
_STR_ARG = re.compile(r'"((?:[^"\\]|\\.)*)"')
_NOISE_PREFIXES = ("/dev/", "/proc/", "/sys/", "/etc/ld.so", "/lib", "/usr/lib")
_INET = re.compile(r'sin6?_port=htons\((\d+)\).*?inet_(?:addr|pton)\((?:AF_INET6?, )?"([^"]+)"')


def parse_strace(text: str) -> list[BehaviorEvent]:
    """Parse ``strace -f -tt`` output into process/file/network events."""
    events: list[BehaviorEvent] = []
    for line in text.splitlines():
        m = _STRACE_LINE.match(line.strip())
        if not m:
            continue
        call, args, ts, pid = m["call"], m["args"], m["ts"], m["pid"]
        strs = _STR_ARG.findall(args)
        failed = " = -1 " in args
        detail = {"pid": int(pid), "failed": failed}
        if call in ("execve", "execveat") and strs:
            events.append(BehaviorEvent("process", "exec", strs[0], "strace", ts,
                                        {**detail, "argv": strs[1:]}))
        elif call in ("clone", "clone3", "fork", "vfork") and not failed:
            events.append(BehaviorEvent("process", "spawn", call, "strace", ts, detail))
        elif call in ("open", "openat", "creat") and strs and strs[0].startswith(_NOISE_PREFIXES):
            continue
        elif call in ("open", "openat", "creat") and strs:
            write = any(flag in args for flag in ("O_WRONLY", "O_RDWR", "O_CREAT")) or call == "creat"
            events.append(BehaviorEvent("file", "write" if write else "read", strs[0], "strace", ts, detail))
        elif call in ("unlink", "unlinkat", "rename", "renameat", "renameat2", "chmod", "fchmodat") and strs:
            events.append(BehaviorEvent("file", call, strs[-1] if "rename" in call else strs[0],
                                        "strace", ts, detail))
        elif call in ("connect", "sendto") and "sin" in args:
            n = _INET.search(args)
            if n:
                port, host = n.group(1), n.group(2)
                events.append(BehaviorEvent("network", call, f"{host}:{port}", "strace", ts,
                                            {**detail, "ip": host, "port": int(port)}))
    return events


# --------------------------------------------------------------------- sinkhole

def parse_sinkhole_log(text: str) -> list[BehaviorEvent]:
    """Parse the sinkhole's JSON-lines log (see ``sandbox/sinkhole.py``)."""
    events: list[BehaviorEvent] = []
    for line in text.splitlines():
        if not line.strip():
            continue
        rec = json.loads(line)
        if rec["type"] == "dns":
            events.append(BehaviorEvent("dns", "query", rec["qname"], "sinkhole", rec.get("ts", ""),
                                        {"qtype": rec.get("qtype"), "client": rec.get("client")}))
        elif rec["type"] == "tcp":
            target = rec.get("sni") or rec.get("http_host") or f"{rec.get('dst_ip', '?')}:{rec['port']}"
            events.append(BehaviorEvent("network", "connect", target, "sinkhole", rec.get("ts", ""),
                                        {k: v for k, v in rec.items() if k not in ("type", "ts")}))
    return events


# --------------------------------------------------------------------- docker diff

def parse_docker_diff(text: str) -> list[BehaviorEvent]:
    action = {"A": "created", "C": "changed", "D": "deleted"}
    events = []
    for line in text.splitlines():
        parts = line.strip().split(" ", 1)
        if len(parts) == 2 and parts[0] in action:
            events.append(BehaviorEvent("file", action[parts[0]], parts[1], "docker-diff"))
    return events


# --------------------------------------------------------------------- Sysmon (VM backend)

_SYSMON = {
    1: ("process", "create", "Image"),
    3: ("network", "connect", "DestinationIp"),
    11: ("file", "created", "TargetFilename"),
    12: ("registry", "create_delete_key", "TargetObject"),
    13: ("registry", "set_value", "TargetObject"),
    14: ("registry", "rename", "TargetObject"),
    22: ("dns", "query", "QueryName"),
    23: ("file", "deleted", "TargetFilename"),
}


def parse_sysmon_jsonl(text: str) -> list[BehaviorEvent]:
    """Parse Sysmon events exported from the guest as JSON lines.

    Each line is an object with ``EventID`` and the event's data fields, e.g. the output
    of ``Get-WinEvent ... | ForEach-Object { ... } | ConvertTo-Json -Compress``.
    """
    events = []
    for line in text.splitlines():
        if not line.strip():
            continue
        rec = json.loads(line)
        spec = _SYSMON.get(int(rec.get("EventID", 0)))
        if not spec:
            continue
        kind, act, field_name = spec
        target = str(rec.get(field_name, ""))
        if kind == "network" and rec.get("DestinationPort"):
            target = f"{target}:{rec['DestinationPort']}"
            if rec.get("DestinationHostname"):
                rec["hostname"] = rec["DestinationHostname"]
        events.append(BehaviorEvent(kind, act, target, "sysmon", str(rec.get("UtcTime", "")), rec))
    return events


# --------------------------------------------------------------------- exfil detection

def detect_exfil(captures_dir: Path, markers: list[str]) -> list[BehaviorEvent]:
    """Look for honeytoken markers in the payloads the sinkhole recorded."""
    events: list[BehaviorEvent] = []
    if not captures_dir.is_dir():
        return events
    needles = [(m, m.encode()) for m in markers if len(m) >= 6]
    for f in sorted(captures_dir.glob("*.bin")):
        data = f.read_bytes()
        hits = sorted({m for m, b in needles if b in data})
        if hits:
            events.append(BehaviorEvent("exfil", "honeytoken_sent", f.name, "sinkhole",
                                        detail={"markers": hits, "bytes": len(data)}))
    return events


def write_events(events: list[BehaviorEvent], path: Path) -> None:
    path.write_text("\n".join(json.dumps(e.to_dict()) for e in events) + ("\n" if events else ""))


def read_events(path: Path) -> list[BehaviorEvent]:
    if not path.exists():
        return []
    return [BehaviorEvent(**json.loads(l)) for l in path.read_text().splitlines() if l.strip()]
