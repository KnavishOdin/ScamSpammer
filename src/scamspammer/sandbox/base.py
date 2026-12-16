from __future__ import annotations

import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

from ..honeytokens import HoneytokenSet
from ..sample import SampleInfo
from .config import SandboxConfig
from .events import BehaviorEvent


class PreflightError(RuntimeError):
    """The environment is not ready. Raised before the sample has been started."""


class CommandRunner:
    """Thin wrapper over subprocess so tests can substitute a fake."""

    def run(self, cmd: list[str], *, check: bool = True, timeout: float | None = None,
            input: bytes | None = None) -> subprocess.CompletedProcess:
        return subprocess.run(cmd, check=check, timeout=timeout, input=input, capture_output=True)


@dataclass
class RunContext:
    run_id: str
    run_dir: Path
    sample_path: Path
    sample: SampleInfo
    honeytokens: HoneytokenSet
    config: SandboxConfig
    detonation_started: bool = False
    notes: list[str] = field(default_factory=list)

    @property
    def victim_home(self) -> Path:
        return self.run_dir / "victim_home"


class Backend(Protocol):
    name: str
    layout: str  # honeytoken layout: "linux" or "windows"

    def supports(self, sample: SampleInfo) -> bool: ...

    def run(self, ctx: RunContext) -> list[BehaviorEvent]:
        """Build a fresh environment, detonate once, collect events, destroy the environment.

        Must set ``ctx.detonation_started = True`` immediately before the sample is
        started, and must tear the environment down even if collection fails.
        """
        ...
