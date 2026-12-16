"""Orchestrates a single detonation: ledger claim -> decoys -> backend -> report."""

from __future__ import annotations

import json
import time
from collections import Counter
from pathlib import Path

from ..honeytokens import generate_honeytokens
from ..ledger import STATUS_ABORTED_BEFORE_DETONATION, STATUS_DETONATED, DetonationLedger
from ..sample import Quarantine
from .base import Backend, RunContext
from .config import SandboxConfig
from .events import BehaviorEvent, detect_exfil, write_events


def summarize(events: list[BehaviorEvent]) -> dict:
    by_kind = Counter(e.kind for e in events)
    def uniq(kind, action=None):
        return sorted({e.target for e in events if e.kind == kind and (action is None or e.action == action)})
    return {
        "event_counts": dict(by_kind),
        "dns_queries": uniq("dns"),
        "network_targets": uniq("network"),
        "processes": uniq("process", "exec") or uniq("process", "create"),
        "files_written": uniq("file", "write") + uniq("file", "created"),
        "registry_changes": uniq("registry"),
        "exfiltrated_honeytokens": sorted({m for e in events if e.kind == "exfil" for m in e.detail["markers"]}),
    }


def detonate(sha256: str, *, quarantine: Quarantine, ledger: DetonationLedger, backend: Backend,
             runs_root: Path | str, config: SandboxConfig | None = None,
             canary_domain: str = "example.com") -> Path:
    """Detonate a quarantined sample exactly once and return the run directory."""
    config = config or SandboxConfig()
    config.validate()
    info = quarantine.info(sha256)
    sample_path = quarantine.path_for(sha256)
    run_id = f"{time.strftime('%Y%m%d%H%M%S')}-{info.sha256[:12]}"
    run_dir = Path(runs_root) / run_id

    ledger.claim(info.sha256, run_id)  # raises AlreadyDetonated on a second attempt
    run_dir.mkdir(parents=True, exist_ok=False)
    honeytokens = generate_honeytokens(run_id, canary_domain)
    ctx = RunContext(run_id=run_id, run_dir=run_dir, sample_path=sample_path, sample=info,
                     honeytokens=honeytokens, config=config)
    honeytokens.write(ctx.victim_home, layout=backend.layout)

    started = time.time()
    try:
        events = backend.run(ctx)
    except BaseException:
        ledger.mark(info.sha256, STATUS_DETONATED if ctx.detonation_started else STATUS_ABORTED_BEFORE_DETONATION)
        raise
    ledger.mark(info.sha256, STATUS_DETONATED)

    events += detect_exfil(run_dir / "sinkhole" / "captures", honeytokens.markers())
    write_events(events, run_dir / "events.jsonl")
    report = {
        "run_id": run_id,
        "backend": backend.name,
        "sample": {"sha256": info.sha256, "sha1": info.sha1, "md5": info.md5,
                   "size": info.size, "file_type": info.file_type, "original_name": info.original_name},
        "started_at": started,
        "duration_s": round(time.time() - started, 1),
        "timeout_s": config.timeout,
        "network_policy": config.network,
        "notes": ctx.notes,
        "summary": summarize(events),
    }
    (run_dir / "report.json").write_text(json.dumps(report, indent=2))
    return run_dir
