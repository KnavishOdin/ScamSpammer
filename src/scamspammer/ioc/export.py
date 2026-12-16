"""Export IOCs as JSON, CSV, or a STIX 2.1 bundle."""

from __future__ import annotations

import csv
import io
import json
import uuid
from datetime import datetime, timezone

from .extractor import IOCSet

_NS = uuid.UUID("6f1d3c52-6a4a-4f7e-9a0e-5c3c7d1b2a10")  # stable namespace for deterministic ids

_STIX_PATTERN = {
    "domain": "[domain-name:value = '{v}']",
    "ipv4": "[ipv4-addr:value = '{v}']",
    "url": "[url:value = '{v}']",
    "email": "[email-addr:value = '{v}']",
    "md5": "[file:hashes.MD5 = '{v}']",
    "sha1": "[file:hashes.'SHA-1' = '{v}']",
    "sha256": "[file:hashes.'SHA-256' = '{v}']",
    "discord_webhook": "[url:value = '{v}']",
}


def _ts() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def to_json(iocs: IOCSet, meta: dict | None = None) -> str:
    return json.dumps({"meta": meta or {}, "iocs": [i.to_dict() for i in iocs]}, indent=2)


def to_csv(iocs: IOCSet) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["type", "value", "defanged", "sources", "context"])
    for i in iocs:
        d = i.to_dict()
        w.writerow([d["type"], d["value"], d["defanged"], ";".join(d["sources"]), ";".join(d["context"])])
    return buf.getvalue()


def to_stix(iocs: IOCSet, *, sample_name: str = "scam downloader", sha256: str | None = None) -> str:
    """A STIX 2.1 bundle: one malware SDO plus an indicator per IOC, linked by relationships.

    Wallets and Telegram bot tokens have no standard STIX observable, so they become
    indicators with a custom ``x_scamspammer_value`` property and a descriptive pattern.
    """
    now = _ts()
    malware_id = f"malware--{uuid.uuid5(_NS, sha256 or sample_name)}"
    objects: list[dict] = [{
        "type": "malware", "spec_version": "2.1", "id": malware_id, "created": now, "modified": now,
        "name": sample_name, "is_family": False, "malware_types": ["spyware", "downloader"],
    }]
    for i in iocs:
        esc = i.value.replace("\\", "\\\\").replace("'", "\\'")
        if i.type in _STIX_PATTERN:
            pattern = _STIX_PATTERN[i.type].format(v=esc)
            extra = {}
        else:
            pattern = f"[artifact:payload_bin MATCHES '{esc}']"
            extra = {"x_scamspammer_type": i.type, "x_scamspammer_value": i.value}
        ind_id = f"indicator--{uuid.uuid5(_NS, i.type + ':' + i.value)}"
        objects.append({
            "type": "indicator", "spec_version": "2.1", "id": ind_id, "created": now, "modified": now,
            "name": f"{i.type}: {i.value}", "description": "; ".join(i.context) or None,
            "indicator_types": ["malicious-activity"], "pattern": pattern, "pattern_type": "stix",
            "valid_from": now, "labels": sorted(i.sources), **extra,
        })
        objects.append({
            "type": "relationship", "spec_version": "2.1",
            "id": f"relationship--{uuid.uuid5(_NS, ind_id + malware_id)}", "created": now, "modified": now,
            "relationship_type": "indicates", "source_ref": ind_id, "target_ref": malware_id,
        })
    for o in objects:
        if o.get("description") is None:
            o.pop("description", None)
    return json.dumps({"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": objects}, indent=2)
