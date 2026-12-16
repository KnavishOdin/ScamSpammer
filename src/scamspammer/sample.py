"""Sample intake and quarantine.

Nothing in this module executes a sample. Samples are stored by SHA-256, with every
execute bit removed, under a quarantine directory, alongside a metadata file. The
original filename is kept only as defanged metadata so that double-clicking in a file
browser cannot launch it.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
from dataclasses import asdict, dataclass
from pathlib import Path

SAMPLE_FILENAME = "sample.bin"
META_FILENAME = "meta.json"

# Magic numbers for the formats scam downloaders most often arrive in.
_MAGIC = [
    (b"MZ", "pe"),
    (b"\x7fELF", "elf"),
    (b"\xcf\xfa\xed\xfe", "macho"),
    (b"\xce\xfa\xed\xfe", "macho"),
    (b"\xca\xfe\xba\xbe", "macho-fat"),
    (b"PK\x03\x04", "zip"),
    (b"Rar!", "rar"),
    (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"%PDF", "pdf"),
    (b"\xd0\xcf\x11\xe0", "ole"),
    (b"#!", "script"),
]


@dataclass(frozen=True)
class SampleInfo:
    sha256: str
    sha1: str
    md5: str
    size: int
    file_type: str
    original_name: str  # defanged, metadata only

    @property
    def platform(self) -> str:
        """Best guess at the OS the sample targets, used to pick a sandbox backend."""
        if self.file_type in ("pe", "ole"):
            return "windows"
        if self.file_type in ("elf", "script"):
            return "linux"
        if self.file_type.startswith("macho"):
            return "macos"
        return "unknown"


def hash_file(path: Path) -> dict[str, str]:
    hashes = {"md5": hashlib.md5(), "sha1": hashlib.sha1(), "sha256": hashlib.sha256()}
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            for h in hashes.values():
                h.update(chunk)
    return {name: h.hexdigest() for name, h in hashes.items()}


def sniff_type(path: Path) -> str:
    with open(path, "rb") as fh:
        head = fh.read(16)
    for magic, name in _MAGIC:
        if head.startswith(magic):
            return name
    return "unknown"


def defang_name(name: str) -> str:
    """Make a filename inert: no executable extension survives."""
    return name.replace(".", "[.]")


class Quarantine:
    """A directory of samples keyed by SHA-256. Files are stored read-only, never executable."""

    def __init__(self, root: Path | str):
        self.root = Path(root)

    def ingest(self, path: Path | str, *, move: bool = False) -> SampleInfo:
        src = Path(path)
        if not src.is_file():
            raise FileNotFoundError(src)
        hashes = hash_file(src)
        info = SampleInfo(
            sha256=hashes["sha256"],
            sha1=hashes["sha1"],
            md5=hashes["md5"],
            size=src.stat().st_size,
            file_type=sniff_type(src),
            original_name=defang_name(src.name),
        )
        dest_dir = self.root / info.sha256
        dest_dir.mkdir(parents=True, exist_ok=True)
        dest = dest_dir / SAMPLE_FILENAME
        if not dest.exists():
            if move:
                shutil.move(str(src), dest)
            else:
                shutil.copyfile(src, dest)
        # Read-only for the owner, nothing for anyone else, never executable.
        os.chmod(dest, stat.S_IRUSR)
        (dest_dir / META_FILENAME).write_text(json.dumps(asdict(info), indent=2))
        return info

    def path_for(self, sha256: str) -> Path:
        p = self.root / sha256.lower() / SAMPLE_FILENAME
        if not p.is_file():
            raise FileNotFoundError(f"sample {sha256} is not in quarantine {self.root}")
        return p

    def info(self, sha256: str) -> SampleInfo:
        meta = self.root / sha256.lower() / META_FILENAME
        return SampleInfo(**json.loads(meta.read_text()))
