"""The detonation ledger: one detonation per sample, enforced.

This is the mechanism behind the tool's "one response per sample" rule. Each sample
hash can be claimed for detonation exactly once. The only exception is a run that was
aborted *before* the sample started executing (for example, Docker was not running), in
which case nothing reached the sample and the claim may be retried.

There is intentionally no "--force" or "--count" option. Repeatedly running a sample so
that it re-sends decoy data to its operator's collection server is out of scope for
this project; see README.md.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

from .errors import AlreadyDetonated

STATUS_CLAIMED = "claimed"
STATUS_ABORTED_BEFORE_DETONATION = "aborted_before_detonation"
STATUS_DETONATED = "detonated"


class DetonationLedger:
    def __init__(self, path: Path | str):
        self.path = Path(path)

    def _load(self) -> dict:
        if not self.path.exists():
            return {}
        return json.loads(self.path.read_text())

    def _save(self, data: dict) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=2, sort_keys=True))
        os.replace(tmp, self.path)

    def record(self, sha256: str) -> dict | None:
        return self._load().get(sha256.lower())

    def claim(self, sha256: str, run_id: str) -> None:
        data = self._load()
        key = sha256.lower()
        prior = data.get(key)
        if prior and prior["status"] != STATUS_ABORTED_BEFORE_DETONATION:
            raise AlreadyDetonated(
                f"sample {key} was already detonated in run {prior['run_id']} "
                f"(status: {prior['status']}). ScamSpammer runs each sample once; "
                "re-use the existing run's artifacts instead."
            )
        data[key] = {"run_id": run_id, "status": STATUS_CLAIMED, "claimed_at": time.time()}
        self._save(data)

    def mark(self, sha256: str, status: str) -> None:
        data = self._load()
        key = sha256.lower()
        if key not in data:
            raise KeyError(key)
        if data[key]["status"] == STATUS_DETONATED and status != STATUS_DETONATED:
            # Once a sample has run, that fact can never be erased from the ledger.
            return
        data[key]["status"] = status
        data[key]["updated_at"] = time.time()
        self._save(data)
