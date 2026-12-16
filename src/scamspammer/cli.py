"""Command-line interface.

    scamspammer ingest SAMPLE                 # hash + quarantine (never executes)
    scamspammer detonate SHA256 [--backend docker|vm]
    scamspammer iocs RUN_DIR --format json|csv|stix
    scamspammer static SHA256 --format ...    # IOC extraction without running anything
    scamspammer honeytokens OUT_DIR           # preview a decoy profile
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .errors import ScamSpammerError
from .honeytokens import generate_honeytokens
from .ioc import extract_from_run, extract_from_sample, to_csv, to_json, to_stix
from .ledger import DetonationLedger
from .sample import Quarantine
from .sandbox.base import PreflightError
from .sandbox.config import SandboxConfig


def _workspace(args) -> tuple[Quarantine, DetonationLedger, Path]:
    ws = Path(args.workspace)
    return Quarantine(ws / "quarantine"), DetonationLedger(ws / "ledger.json"), ws / "runs"


def _emit(iocs, fmt: str, out: str | None, **stix_kwargs) -> None:
    text = {"json": lambda: to_json(iocs), "csv": lambda: to_csv(iocs),
            "stix": lambda: to_stix(iocs, **stix_kwargs)}[fmt]()
    if out:
        Path(out).write_text(text)
        print(f"wrote {len(iocs)} indicators to {out}")
    else:
        sys.stdout.write(text)


def cmd_ingest(args) -> int:
    q, _, _ = _workspace(args)
    info = q.ingest(args.sample, move=args.move)
    print(json.dumps({**info.__dict__, "platform": info.platform}, indent=2))
    return 0


def cmd_detonate(args) -> int:
    from .sandbox.runner import detonate

    q, ledger, runs = _workspace(args)
    cfg = SandboxConfig(timeout=args.timeout)
    if args.backend == "docker":
        from .sandbox.docker_backend import DockerBackend
        backend = DockerBackend()
    else:
        from .sandbox.vm_backend import LibvirtBackend, VMConfig
        if not args.vm_domain:
            print("--vm-domain is required for the vm backend", file=sys.stderr)
            return 2
        backend = LibvirtBackend(VMConfig(domain=args.vm_domain, snapshot=args.vm_snapshot,
                                          network=args.vm_network, sinkhole_dir=args.vm_sinkhole_dir))
    run_dir = detonate(args.sha256, quarantine=q, ledger=ledger, backend=backend, runs_root=runs,
                       config=cfg, canary_domain=args.canary_domain)
    report = json.loads((run_dir / "report.json").read_text())
    print(json.dumps(report["summary"], indent=2))
    print(f"\nrun directory: {run_dir}")
    return 0


def cmd_iocs(args) -> int:
    run_dir = Path(args.run_dir)
    iocs = extract_from_run(run_dir)
    sha = None
    rp = run_dir / "report.json"
    if rp.exists():
        sha = json.loads(rp.read_text())["sample"]["sha256"]
    _emit(iocs, args.format, args.out, sha256=sha)
    return 0


def cmd_static(args) -> int:
    q, _, _ = _workspace(args)
    iocs = extract_from_sample(q.path_for(args.sha256))
    _emit(iocs, args.format, args.out, sha256=args.sha256)
    return 0


def cmd_honeytokens(args) -> int:
    hs = generate_honeytokens("preview", args.canary_domain)
    manifest = hs.write(Path(args.out_dir), layout=args.layout)
    print(f"decoy profile written to {args.out_dir}; manifest at {manifest}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="scamspammer", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--workspace", default="./workspace",
                   help="directory holding quarantine/, runs/ and ledger.json (default ./workspace)")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("ingest", help="hash and quarantine a sample (does not execute it)")
    s.add_argument("sample")
    s.add_argument("--move", action="store_true", help="move instead of copy")
    s.set_defaults(func=cmd_ingest)

    s = sub.add_parser("detonate", help="run a quarantined sample ONCE in an isolated sandbox")
    s.add_argument("sha256")
    s.add_argument("--backend", choices=["docker", "vm"], default="docker")
    s.add_argument("--timeout", type=int, default=120)
    s.add_argument("--canary-domain", default="example.com",
                   help="domain you control, used for decoy email addresses")
    s.add_argument("--vm-domain")
    s.add_argument("--vm-snapshot", default="clean")
    s.add_argument("--vm-network", default="scamspammer-isolated")
    s.add_argument("--vm-sinkhole-dir")
    s.set_defaults(func=cmd_detonate)

    for name, func, helptext in (("iocs", cmd_iocs, "extract IOCs from a run directory"),
                                 ("static", cmd_static, "extract IOCs from a sample's strings without running it")):
        s = sub.add_parser(name, help=helptext)
        s.add_argument("run_dir" if name == "iocs" else "sha256")
        s.add_argument("--format", choices=["json", "csv", "stix"], default="json")
        s.add_argument("--out")
        s.set_defaults(func=func)

    s = sub.add_parser("honeytokens", help="write a decoy profile to a directory for inspection")
    s.add_argument("out_dir")
    s.add_argument("--layout", choices=["linux", "windows"], default="linux")
    s.add_argument("--canary-domain", default="example.com")
    s.set_defaults(func=cmd_honeytokens)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (ScamSpammerError, PreflightError, FileNotFoundError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
