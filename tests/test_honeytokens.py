import json
import sqlite3

from scamspammer.honeytokens import generate_honeytokens
from scamspammer.ioc.extractor import _bech32_ok


def test_decoys_are_on_canary_domain_and_tagged():
    hs = generate_honeytokens("r1", "canary.test")
    assert all(c["username"].endswith("@canary.test") for c in hs.credentials)
    assert all(hs.canary_id in c["username"] for c in hs.credentials)
    assert all(hs.canary_id in c["value"] for c in hs.cookies)
    assert hs.canary_id in hs.persona["email"]


def test_credential_count_is_capped():
    assert len(generate_honeytokens("r", n_credentials=10_000).credentials) <= 20


def test_wallet_address_is_not_a_valid_bech32_address():
    # The decoy must never be a real, fundable address.
    for _ in range(20):
        assert not _bech32_ok(generate_honeytokens("r").wallet["address"])


def test_write_linux_layout(tmp_path):
    hs = generate_honeytokens("r1", "canary.test")
    manifest = hs.write(tmp_path / "home", layout="linux")
    login = tmp_path / "home/.config/google-chrome/Default/Login Data"
    rows = sqlite3.connect(login).execute("select username_value from logins").fetchall()
    assert {r[0] for r in rows} == {c["username"] for c in hs.credentials}
    assert (tmp_path / "home/.electrum/wallets/default_wallet").exists()
    assert (tmp_path / "home/Desktop/passwords.txt").exists()
    # The manifest lives outside the decoy home so the sample cannot read it.
    assert manifest.parent == tmp_path
    assert json.loads(manifest.read_text())["canary_id"] == hs.canary_id


def test_write_windows_layout(tmp_path):
    hs = generate_honeytokens("r1")
    hs.write(tmp_path / "home", layout="windows")
    assert (tmp_path / "home/AppData/Local/Google/Chrome/User Data/Default/Login Data").exists()
    assert (tmp_path / "home/AppData/Roaming/Electrum/wallets/default_wallet").exists()
