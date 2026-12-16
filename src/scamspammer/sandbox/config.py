from __future__ import annotations

from dataclasses import dataclass

from ..errors import SafetyViolation

MAX_TIMEOUT_SECONDS = 600


@dataclass(frozen=True)
class SandboxConfig:
    timeout: int = 120            # seconds the sample may run before the environment is destroyed
    memory: str = "1g"
    cpus: str = "1"
    pids_limit: int = 256
    sinkhole_ip: str = "10.66.0.2"
    detonator_ip: str = "10.66.0.10"
    subnet: str = "10.66.0.0/24"
    sinkhole_image: str = "scamspammer/sinkhole:latest"
    detonator_image: str = "scamspammer/linux-detonator:latest"
    # Network policy. "sinkhole" is the only mode: every DNS lookup resolves to the
    # sinkhole, and the network has no route to the internet. There is no live-egress mode.
    network: str = "sinkhole"

    def validate(self) -> None:
        if self.network != "sinkhole":
            raise SafetyViolation("only the 'sinkhole' network mode is supported")
        if not 1 <= self.timeout <= MAX_TIMEOUT_SECONDS:
            raise SafetyViolation(f"timeout must be between 1 and {MAX_TIMEOUT_SECONDS} seconds")
