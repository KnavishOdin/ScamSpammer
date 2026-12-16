import json
import subprocess

import pytest

from scamspammer.errors import AlreadyDetonated, SafetyViolation
from scamspammer.ledger import DetonationLedger
from scamspammer.sample import Quarantine
from scamspammer.sandbox.base import PreflightError
from scamspammer.sandbox.config import SandboxConfig
from scamspammer.sandbox.docker_backend import DockerBackend
from scamspammer.sandbox.runner import detonate
from scamspammer.sandbox.vm_backend import check_network_isolated


class FakeDocker:
    """Records docker commands and simulates a run that writes artifacts."""

    def __init__(self, internal="true", images=True):
        self.calls, self.internal, self.images = [], internal, images
        self.sink_out = None

    def run(self, cmd, check=True, timeout=None, input=None):
        self.calls.append(cmd)
        args = cmd[1:]
        out = b""
        rc = 0
        if args[:2] == ["image", "inspect"]:
            rc = 0 if self.images else 1
        elif args[:2] == ["network", "inspect"]:
            out = self.internal.encode() + b"\n"
        elif args[0] == "run":
            self.sink_out = [a for a in args if a.endswith(":/out")][0].rsplit(":", 1)[0]
        elif args[0] == "diff":
            out = b"A /tmp/run\nA /tmp/run/update\n"
        elif args[0] == "stop":
            import pathlib
            p = pathlib.Path(self.sink_out)
            (p / "captures").mkdir(parents=True, exist_ok=True)
            (p / "sinkhole.jsonl").write_text(
                json.dumps({"type": "dns", "qname": "panel.evil.top"}) + "\n" +
                json.dumps({"type": "tcp", "port": 80, "http_host": "panel.evil.top", "capture": "00001.bin",
                            "http_request_line": "POST /gate HTTP/1.1"}) + "\n")
            (p / "captures/00001.bin").write_bytes(b"POST /gate HTTP/1.1\r\n\r\n" + self.exfil)
        return subprocess.CompletedProcess(cmd, rc, out, b"")


@pytest.fixture
def ws(tmp_path):
    q = Quarantine(tmp_path / "q")
    s = tmp_path / "dropper"
    s.write_bytes(b"\x7fELF\x02\x01\x01fake elf")
    info = q.ingest(s)
    return q, DetonationLedger(tmp_path / "ledger.json"), tmp_path / "runs", info


def test_full_run_with_fake_docker(ws, monkeypatch):
    q, ledger, runs, info = ws
    fake = FakeDocker()
    # Make the fake "sample" exfiltrate the first decoy credential it was given.
    import scamspammer.sandbox.runner as runner_mod
    orig = runner_mod.generate_honeytokens

    def gen(*a, **k):
        hs = orig(*a, **k)
        fake.exfil = hs.credentials[0]["username"].encode()
        return hs
    monkeypatch.setattr(runner_mod, "generate_honeytokens", gen)

    run_dir = detonate(info.sha256, quarantine=q, ledger=ledger, backend=DockerBackend(runner=fake),
                       runs_root=runs, config=SandboxConfig(timeout=5))
    report = json.loads((run_dir / "report.json").read_text())
    assert report["summary"]["dns_queries"] == ["panel.evil.top"]
    assert fake.exfil.decode() in report["summary"]["exfiltrated_honeytokens"]
    flat = [" ".join(c) for c in fake.calls]
    assert any("network create --internal" in c for c in flat)
    assert any("--cap-drop ALL" in c and c.split()[1] == "create" for c in flat)
    assert not any(" -v " in c and c.split()[1] == "create" for c in flat), "detonator must have no host mounts"
    # Teardown always happens.
    assert any(c.startswith("docker rm -f ss-det-") for c in flat)
    assert any(c.startswith("docker network rm") for c in flat)
    assert ledger.record(info.sha256)["status"] == "detonated"
    with pytest.raises(AlreadyDetonated):
        detonate(info.sha256, quarantine=q, ledger=ledger, backend=DockerBackend(runner=FakeDocker()),
                 runs_root=runs)


def test_refuses_non_internal_network_and_tears_down(ws):
    q, ledger, runs, info = ws
    fake = FakeDocker(internal="false")
    with pytest.raises(SafetyViolation):
        detonate(info.sha256, quarantine=q, ledger=ledger, backend=DockerBackend(runner=fake), runs_root=runs)
    flat = [" ".join(c) for c in fake.calls]
    assert not any(c.startswith("docker start") for c in flat)
    assert any(c.startswith("docker network rm") for c in flat)
    # Nothing ran, so the sample may be retried once the host is fixed.
    assert ledger.record(info.sha256)["status"] == "aborted_before_detonation"


def test_missing_images_is_preflight_error(ws):
    q, ledger, runs, info = ws
    with pytest.raises(PreflightError):
        detonate(info.sha256, quarantine=q, ledger=ledger, backend=DockerBackend(runner=FakeDocker(images=False)),
                 runs_root=runs)


def test_config_rejects_other_network_modes_and_long_timeouts():
    with pytest.raises(SafetyViolation):
        SandboxConfig(network="live").validate()
    with pytest.raises(SafetyViolation):
        SandboxConfig(timeout=100_000).validate()


def test_vm_network_must_be_isolated():
    check_network_isolated("<network><name>iso</name><bridge name='virbr9'/></network>")
    with pytest.raises(SafetyViolation):
        check_network_isolated("<network><name>default</name><forward mode='nat'/></network>")
