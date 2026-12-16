"""libvirt/QEMU backend for Windows samples (EXPERIMENTAL).

Most scam downloaders and infostealers are Windows PE files, which need a real Windows
guest. This backend drives an analysis VM you prepare once (see docs/vm-setup.md):

* the guest has Sysmon and the QEMU guest agent installed, and a clean snapshot;
* its only NIC is on a libvirt network with NO ``<forward>`` element (fully isolated),
  where the guest's DNS and default gateway point at a sinkhole host.

Per run, the backend refuses to continue unless the network is isolated, reverts to
the clean snapshot, copies the decoy profile and sample in through the guest agent,
starts the sample once, waits, exports Sysmon events, and then powers off and reverts
the guest so nothing from the run survives.
"""

from __future__ import annotations

import base64
import json
import shutil
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path

from ..errors import SafetyViolation
from ..sample import SampleInfo
from .base import CommandRunner, PreflightError, RunContext
from .events import BehaviorEvent, parse_sinkhole_log, parse_sysmon_jsonl

GUEST_ROOT = "C:\\scamspammer"
GUEST_PROFILE = "C:\\Users\\victim"

SYSMON_EXPORT_PS = r"""
$ev = Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -ErrorAction SilentlyContinue
$ev | ForEach-Object {
  $x = [xml]$_.ToXml(); $o = @{ EventID = $_.Id }
  $x.Event.EventData.Data | ForEach-Object { $o[$_.Name] = $_.'#text' }
  $o | ConvertTo-Json -Compress
} | Set-Content -Encoding UTF8 C:\scamspammer\sysmon.jsonl
"""


@dataclass
class VMConfig:
    domain: str
    snapshot: str = "clean"
    network: str = "scamspammer-isolated"
    sinkhole_dir: str | None = None  # where the network's sinkhole writes sinkhole.jsonl/captures
    connect_uri: str = "qemu:///system"


class GuestAgent:
    """Minimal qemu-guest-agent client over ``virsh qemu-agent-command``."""

    def __init__(self, runner: CommandRunner, cfg: VMConfig):
        self.runner, self.cfg = runner, cfg

    def _cmd(self, execute: str, **arguments) -> dict:
        payload = json.dumps({"execute": execute, "arguments": arguments} if arguments else {"execute": execute})
        out = self.runner.run(["virsh", "-c", self.cfg.connect_uri, "qemu-agent-command",
                               self.cfg.domain, payload], timeout=60)
        return json.loads(out.stdout.decode() or "{}").get("return", {})

    def wait_ready(self, timeout: int = 300) -> None:
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                self._cmd("guest-ping")
                return
            except Exception:
                time.sleep(5)
        raise PreflightError("guest agent did not respond")

    def write_file(self, path: str, data: bytes) -> None:
        h = self._cmd("guest-file-open", path=path, mode="wb")
        for i in range(0, len(data), 48 * 1024):
            self._cmd("guest-file-write", handle=h, **{"buf-b64": base64.b64encode(data[i:i + 48 * 1024]).decode()})
        self._cmd("guest-file-close", handle=h)

    def read_file(self, path: str) -> bytes:
        h = self._cmd("guest-file-open", path=path, mode="rb")
        chunks = []
        while True:
            r = self._cmd("guest-file-read", handle=h, count=48 * 1024)
            chunks.append(base64.b64decode(r.get("buf-b64", "")))
            if r.get("eof") or not r.get("count"):
                break
        self._cmd("guest-file-close", handle=h)
        return b"".join(chunks)

    def exec(self, path: str, args: list[str], wait: bool = True, timeout: int = 120) -> int | None:
        r = self._cmd("guest-exec", path=path, arg=args, **{"capture-output": True})
        pid = r["pid"]
        if not wait:
            return pid
        deadline = time.time() + timeout
        while time.time() < deadline:
            st = self._cmd("guest-exec-status", pid=pid)
            if st.get("exited"):
                return st.get("exitcode")
            time.sleep(2)
        return None

    def mkdir(self, path: str) -> None:
        self.exec("cmd.exe", ["/c", "mkdir", path])


def check_network_isolated(xml_text: str) -> None:
    root = ET.fromstring(xml_text)
    if root.find("forward") is not None:
        mode = root.find("forward").get("mode", "nat")
        raise SafetyViolation(
            f"libvirt network has <forward mode='{mode}'>, so the guest could reach the internet. "
            "Use an isolated network (no <forward> element)."
        )


class LibvirtBackend:
    name = "vm"
    layout = "windows"

    def __init__(self, cfg: VMConfig, runner: CommandRunner | None = None):
        self.cfg = cfg
        self.runner = runner or CommandRunner()
        self.agent = GuestAgent(self.runner, cfg)

    def supports(self, sample: SampleInfo) -> bool:
        return sample.platform in ("windows", "unknown")

    def _virsh(self, *args: str, check: bool = True):
        return self.runner.run(["virsh", "-c", self.cfg.connect_uri, *args], check=check, timeout=300)

    def preflight(self, ctx: RunContext) -> None:
        if not self.supports(ctx.sample):
            raise PreflightError(f"VM backend expects a Windows sample, got '{ctx.sample.file_type}'")
        check_network_isolated(self._virsh("net-dumpxml", self.cfg.network).stdout.decode())
        iflist = self._virsh("domiflist", self.cfg.domain).stdout.decode()
        nets = {line.split()[2] for line in iflist.splitlines()[2:] if len(line.split()) >= 3}
        if nets != {self.cfg.network}:
            raise SafetyViolation(f"guest NICs are on {sorted(nets)}; expected only '{self.cfg.network}'")

    def run(self, ctx: RunContext) -> list[BehaviorEvent]:
        self.preflight(ctx)
        events: list[BehaviorEvent] = []
        try:
            self._virsh("snapshot-revert", self.cfg.domain, self.cfg.snapshot, "--running", "--force")
            self.agent.wait_ready()
            self.agent.mkdir(GUEST_ROOT)
            for f in sorted(ctx.victim_home.rglob("*")):
                rel = f.relative_to(ctx.victim_home)
                guest_path = GUEST_PROFILE + "\\" + str(rel).replace("/", "\\")
                if f.is_dir():
                    self.agent.mkdir(guest_path)
                else:
                    self.agent.write_file(guest_path, f.read_bytes())
            # Executable name is a neutral one chosen here, not the sample's original name.
            guest_sample = GUEST_ROOT + "\\update.exe"
            self.agent.write_file(guest_sample, ctx.sample_path.read_bytes())

            ctx.detonation_started = True
            self.agent.exec(guest_sample, [], wait=False)
            time.sleep(ctx.config.timeout)

            self.agent.write_file(GUEST_ROOT + "\\export.ps1", SYSMON_EXPORT_PS.encode())
            self.agent.exec("powershell.exe", ["-NoProfile", "-ExecutionPolicy", "Bypass",
                                               "-File", GUEST_ROOT + "\\export.ps1"], timeout=300)
            sysmon = self.agent.read_file(GUEST_ROOT + "\\sysmon.jsonl").decode("utf-8-sig", "replace")
            (ctx.run_dir / "sysmon.jsonl").write_text(sysmon)
            events += parse_sysmon_jsonl(sysmon)
            if self.cfg.sinkhole_dir and Path(self.cfg.sinkhole_dir).is_dir():
                # Copy the sinkhole's output next to the run so exfil detection finds it.
                # Clear the sinkhole directory between runs (docs/vm-setup.md).
                shutil.copytree(self.cfg.sinkhole_dir, ctx.run_dir / "sinkhole", dirs_exist_ok=True)
                log = ctx.run_dir / "sinkhole" / "sinkhole.jsonl"
                if log.exists():
                    events += parse_sinkhole_log(log.read_text())
        finally:
            self._virsh("destroy", self.cfg.domain, check=False)
            self._virsh("snapshot-revert", self.cfg.domain, self.cfg.snapshot, "--force", check=False)
        return events
