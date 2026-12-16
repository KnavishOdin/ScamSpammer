"""Container backend for Linux samples (ELF binaries and scripts).

Isolation model:

* a fresh Docker network created with ``--internal`` (no route off the host), and
  verified to be internal before anything runs;
* a sinkhole container on that network answering all DNS and TCP (``sinkhole.py``);
* a detonator container that resolves DNS through the sinkhole, runs as an unprivileged
  user with every capability dropped, ``no-new-privileges``, and pid/memory/CPU limits;
* no host mounts into the detonator at all: the sample and decoy home directory are
  copied in as a tar stream before it starts, and results are copied out after it stops;
* everything is force-removed afterwards, success or failure.

Containers share the host kernel, so this is weaker isolation than a VM. Prefer the VM
backend for anything you suspect contains a kernel or container-escape exploit, and run
this backend on a disposable analysis host, never your daily machine.
"""

from __future__ import annotations

import io
import secrets
import subprocess
import tarfile
from pathlib import Path

from ..errors import SafetyViolation
from ..sample import SampleInfo
from .base import CommandRunner, PreflightError, RunContext
from .events import BehaviorEvent, parse_docker_diff, parse_sinkhole_log, parse_strace


VICTIM_UID = 1000


def tar_for_container(files: dict[str, tuple[Path, int]]) -> bytes:
    """Build a tar stream of ``{archive_name: (source_path, mode)}`` owned by the victim user."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for name, (src, mode) in sorted(files.items()):
            info = tar.gettarinfo(str(src), arcname=name)
            info.uid = info.gid = VICTIM_UID
            info.uname = info.gname = "victim"
            info.mode = mode
            if src.is_dir():
                tar.addfile(info)
            else:
                with open(src, "rb") as fh:
                    tar.addfile(info, fh)
    return buf.getvalue()


def home_tar(home: Path) -> bytes:
    files = {}
    for f in sorted(home.rglob("*")):
        files[str(f.relative_to(home))] = (f, 0o700 if f.is_dir() else 0o600)
    return tar_for_container(files)


class DockerBackend:
    name = "docker"
    layout = "linux"

    def __init__(self, runner: CommandRunner | None = None, docker: str = "docker"):
        self.runner = runner or CommandRunner()
        self.docker = docker

    def supports(self, sample: SampleInfo) -> bool:
        return sample.platform == "linux"

    def _d(self, *args: str, check: bool = True, timeout: float | None = None,
           input: bytes | None = None) -> subprocess.CompletedProcess:
        return self.runner.run([self.docker, *args], check=check, timeout=timeout, input=input)

    # ------------------------------------------------------------------ steps

    def preflight(self, ctx: RunContext) -> None:
        if not self.supports(ctx.sample):
            raise PreflightError(
                f"docker backend only runs Linux samples; this one looks like '{ctx.sample.file_type}'. "
                "Use the VM backend for Windows/macOS samples."
            )
        for image in (ctx.config.sinkhole_image, ctx.config.detonator_image):
            if self._d("image", "inspect", image, check=False).returncode != 0:
                raise PreflightError(f"image {image} not found; run `make images` first")

    def run(self, ctx: RunContext) -> list[BehaviorEvent]:
        self.preflight(ctx)
        cfg = ctx.config
        tag = ctx.run_id.lower()
        net, sink, det = f"ss-net-{tag}", f"ss-sink-{tag}", f"ss-det-{tag}"
        sink_out = ctx.run_dir / "sinkhole"
        det_out = ctx.run_dir / "detonator"
        sink_out.mkdir(parents=True, exist_ok=True)
        events: list[BehaviorEvent] = []
        try:
            self._d("network", "create", "--internal", "--subnet", cfg.subnet, net)
            internal = self._d("network", "inspect", "-f", "{{.Internal}}", net).stdout.decode().strip()
            if internal != "true":
                raise SafetyViolation(f"network {net} is not internal; refusing to detonate")

            self._d("run", "-d", "--name", sink, "--network", net, "--ip", cfg.sinkhole_ip,
                    "--cap-drop", "ALL", "--cap-add", "NET_BIND_SERVICE",
                    "--security-opt", "no-new-privileges",
                    "-v", f"{sink_out.resolve()}:/out", cfg.sinkhole_image,
                    "--ip", cfg.sinkhole_ip, "--out", "/out")

            self._d("create", "--name", det, "--network", net, "--ip", cfg.detonator_ip,
                    "--dns", cfg.sinkhole_ip, "--hostname", f"desktop-{secrets.token_hex(3)}",
                    "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                    "--pids-limit", str(cfg.pids_limit), "--memory", cfg.memory, "--cpus", cfg.cpus,
                    "-e", f"DETONATE_TIMEOUT={cfg.timeout}",
                    cfg.detonator_image)
            self._d("cp", "-a", "-", f"{det}:/home/victim", input=home_tar(ctx.victim_home))
            self._d("cp", "-a", "-", f"{det}:/sample",
                    input=tar_for_container({"sample.bin": (ctx.sample_path, 0o500)}))

            ctx.detonation_started = True
            self._d("start", det)
            try:
                self._d("wait", det, timeout=cfg.timeout + 60)
            except subprocess.TimeoutExpired:
                ctx.notes.append("detonator did not exit within the grace period; killed")
                self._d("kill", det, check=False)

            # Collect.
            diff = self._d("diff", det, check=False).stdout.decode(errors="replace")
            (ctx.run_dir / "docker_diff.txt").write_text(diff)
            # Drop paths we put there ourselves (decoys, the sample, the output dir).
            seeded = {"/home/victim/" + str(f.relative_to(ctx.victim_home)) for f in ctx.victim_home.rglob("*")}
            events += [e for e in parse_docker_diff(diff)
                       if e.target not in seeded and not e.target.startswith(("/sample", "/out"))]
            self._d("cp", f"{det}:/out/.", str(det_out), check=False)
            logs = self._d("logs", det, check=False)
            (ctx.run_dir / "detonator_console.txt").write_bytes(logs.stdout + logs.stderr)
            strace_log = det_out / "strace.log"
            if strace_log.exists():
                events += parse_strace(strace_log.read_text(errors="replace"))
            # Give the sinkhole a moment to flush, then stop it so its log is final.
            self._d("stop", "-t", "2", sink, check=False)
            sink_log = sink_out / "sinkhole.jsonl"
            if sink_log.exists():
                events += parse_sinkhole_log(sink_log.read_text())
        finally:
            for name in (det, sink):
                self._d("rm", "-f", name, check=False)
            self._d("network", "rm", net, check=False)
        return events
