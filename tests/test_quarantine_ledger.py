import json
import os
import stat

import pytest

from scamspammer.errors import AlreadyDetonated
from scamspammer.ledger import (STATUS_ABORTED_BEFORE_DETONATION, STATUS_DETONATED,
                                DetonationLedger)
from scamspammer.sample import Quarantine, defang_name


def test_ingest_is_read_only_and_never_executable(tmp_path):
    src = tmp_path / "Invoice.pdf.exe"
    src.write_bytes(b"MZ\x90\x00fake pe")
    info = Quarantine(tmp_path / "q").ingest(src)
    stored = tmp_path / "q" / info.sha256 / "sample.bin"
    mode = stat.S_IMODE(os.stat(stored).st_mode)
    assert mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH) == 0
    assert mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH) == 0
    assert info.file_type == "pe" and info.platform == "windows"
    assert info.original_name == "Invoice[.]pdf[.]exe"
    assert json.loads((stored.parent / "meta.json").read_text())["sha256"] == info.sha256


def test_defang_name():
    assert defang_name("a.b.exe") == "a[.]b[.]exe"


def test_ledger_allows_one_detonation_only(tmp_path):
    led = DetonationLedger(tmp_path / "ledger.json")
    led.claim("ABC", "run1")
    led.mark("abc", STATUS_DETONATED)
    with pytest.raises(AlreadyDetonated):
        led.claim("abc", "run2")


def test_ledger_claimed_but_unfinished_still_blocks(tmp_path):
    led = DetonationLedger(tmp_path / "ledger.json")
    led.claim("abc", "run1")
    with pytest.raises(AlreadyDetonated):
        led.claim("abc", "run2")


def test_ledger_allows_retry_only_if_aborted_before_detonation(tmp_path):
    led = DetonationLedger(tmp_path / "ledger.json")
    led.claim("abc", "run1")
    led.mark("abc", STATUS_ABORTED_BEFORE_DETONATION)
    led.claim("abc", "run2")
    assert led.record("abc")["run_id"] == "run2"


def test_detonated_status_cannot_be_downgraded(tmp_path):
    led = DetonationLedger(tmp_path / "ledger.json")
    led.claim("abc", "run1")
    led.mark("abc", STATUS_DETONATED)
    led.mark("abc", STATUS_ABORTED_BEFORE_DETONATION)
    assert led.record("abc")["status"] == STATUS_DETONATED
