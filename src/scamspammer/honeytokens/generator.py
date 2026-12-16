"""Honeytoken generator: one convincing, traceable set of decoy loot per detonation.

Everything here is fake. Every credential, cookie, document and wallet carries a
per-run canary marker, and every value is listed in ``manifest.json`` so that:

* the sinkhole capture can prove *which* decoys the sample tried to exfiltrate, and
* if a decoy later shows up somewhere (a login attempt on an account you control, a
  leak dump, a watched wallet), you can tie it back to the exact sample and run.

Decoy emails use a canary domain you supply (``--canary-domain``). Use a domain you
control so that any use of the decoys lands with you. Never point decoys at real
third-party accounts or real people.

Decoys are generated once per run. There is no API for producing large batches to
send at a collection server; that use is out of scope (see README.md).
"""

from __future__ import annotations

import json
import secrets
import sqlite3
import string
import time
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_CANARY_DOMAIN = "example.com"  # RFC 2606 reserved; replace with a domain you control

_FIRST = ["alex", "jordan", "sam", "taylor", "morgan", "casey", "riley", "jamie", "drew", "quinn"]
_LAST = ["walker", "reyes", "chen", "patel", "novak", "okafor", "lindqvist", "moreau", "silva", "kim"]

# Sites infostealers commonly harvest. Decoy usernames are on YOUR canary domain,
# so these entries cannot be used to log in to anything real.
_SITES = [
    "https://accounts.google.com/",
    "https://www.paypal.com/signin",
    "https://www.coinbase.com/signin",
    "https://www.binance.com/en/login",
    "https://discord.com/login",
    "https://store.steampowered.com/login/",
    "https://www.facebook.com/login/",
    "https://login.live.com/",
    "https://www.amazon.com/ap/signin",
    "https://online.chase.example/logon",  # deliberately non-resolving bank-style entry
]

# A tiny non-BIP39 wordlist: decoy seed phrases look right to a human or a regex but
# deliberately fail BIP39 checksum validation, so they can never control real funds.
_SEED_WORDS = (
    "amber anchor april arctic artist autumn badge bamboo banner basket beacon bishop "
    "blossom border bridge bronze butter cabin canal candle canyon carbon castle cedar "
    "chimney cinema circle citrus clover cobalt comet copper coral cotton crystal dawn "
    "delta desert dragon eagle ember falcon fabric feather fossil galaxy garden glacier "
    "harbor hazel helmet island ivory jacket jungle kernel ladder lantern lemon marble "
    "meadow mirror nectar oasis orbit oyster palace pepper pilot planet prism quartz "
    "radar raven ribbon river rocket saddle silver spiral summit timber tunnel velvet "
    "violet walnut willow window winter zebra"
).split()


def _rand(n: int, alphabet: str = string.ascii_letters + string.digits) -> str:
    return "".join(secrets.choice(alphabet) for _ in range(n))


def _password() -> str:
    # Human-looking password: Word + digits + symbol.
    word = secrets.choice(_SEED_WORDS).capitalize()
    return f"{word}{secrets.randbelow(9000) + 1000}{secrets.choice('!@#$%&*')}"


@dataclass
class HoneytokenSet:
    run_id: str
    canary_domain: str
    canary_id: str = field(default_factory=lambda: _rand(12, string.ascii_lowercase + string.digits))
    persona: dict = field(default_factory=dict)
    credentials: list[dict] = field(default_factory=list)
    cookies: list[dict] = field(default_factory=list)
    documents: dict[str, str] = field(default_factory=dict)
    wallet: dict = field(default_factory=dict)

    def markers(self) -> list[str]:
        """Strings that, if seen in captured traffic, prove decoy data was exfiltrated."""
        values = [self.canary_id]
        values += [c["username"] for c in self.credentials]
        values += [c["password"] for c in self.credentials]
        values += [c["value"] for c in self.cookies]
        values += [self.wallet.get("seed", ""), self.wallet.get("address", "")]
        return [v for v in values if v]

    def manifest(self) -> dict:
        return {
            "run_id": self.run_id,
            "canary_id": self.canary_id,
            "canary_domain": self.canary_domain,
            "generated_at": time.time(),
            "persona": self.persona,
            "credentials": self.credentials,
            "cookies": self.cookies,
            "documents": sorted(self.documents),
            "wallet": self.wallet,
            "markers": self.markers(),
        }

    # ------------------------------------------------------------------ writing

    def write(self, home: Path | str, *, layout: str = "linux") -> Path:
        """Write the decoys as a believable user profile under ``home``.

        ``layout`` is ``"linux"`` (for the container backend) or ``"windows"``
        (written under ``home`` as an ``AppData``-style tree, for copying into a VM guest).
        Returns the path of the manifest, which is written *outside* ``home`` so the
        sample never sees it.
        """
        home = Path(home)
        home.mkdir(parents=True, exist_ok=True)
        if layout == "windows":
            chrome = home / "AppData/Local/Google/Chrome/User Data/Default"
            electrum = home / "AppData/Roaming/Electrum/wallets"
            docs = home / "Documents"
            desktop = home / "Desktop"
        elif layout == "linux":
            chrome = home / ".config/google-chrome/Default"
            electrum = home / ".electrum/wallets"
            docs = home / "Documents"
            desktop = home / "Desktop"
        else:
            raise ValueError(f"unknown layout {layout!r}")
        for d in (chrome, electrum, docs, desktop):
            d.mkdir(parents=True, exist_ok=True)

        self._write_login_data(chrome / "Login Data")
        self._write_cookies(chrome / "Cookies")
        (electrum / "default_wallet").write_text(json.dumps(self.wallet["electrum_file"], indent=2))
        for name, body in self.documents.items():
            target = desktop if name.endswith(".txt") else docs
            (target / name).write_text(body)

        manifest_path = home.parent / f"{home.name}.honeytokens.json"
        manifest_path.write_text(json.dumps(self.manifest(), indent=2))
        return manifest_path

    def _write_login_data(self, path: Path) -> None:
        # Same table/columns infostealers query in Chromium's "Login Data" SQLite file.
        # Passwords are stored unencrypted; real Chromium encrypts them, so a careful
        # stealer may notice. See README "Known limitations".
        path.unlink(missing_ok=True)
        con = sqlite3.connect(path)
        con.execute(
            "CREATE TABLE logins (origin_url TEXT, action_url TEXT, username_element TEXT,"
            " username_value TEXT, password_element TEXT, password_value BLOB,"
            " signon_realm TEXT, date_created INTEGER, times_used INTEGER)"
        )
        for c in self.credentials:
            con.execute(
                "INSERT INTO logins VALUES (?,?,?,?,?,?,?,?,?)",
                (c["url"], c["url"], "email", c["username"], "password",
                 c["password"].encode(), c["url"], 13300000000000000, secrets.randbelow(40) + 1),
            )
        con.commit()
        con.close()

    def _write_cookies(self, path: Path) -> None:
        path.unlink(missing_ok=True)
        con = sqlite3.connect(path)
        con.execute(
            "CREATE TABLE cookies (host_key TEXT, name TEXT, value TEXT, path TEXT,"
            " expires_utc INTEGER, is_secure INTEGER, is_httponly INTEGER)"
        )
        for c in self.cookies:
            con.execute(
                "INSERT INTO cookies VALUES (?,?,?,?,?,?,?)",
                (c["host"], c["name"], c["value"], "/", 13400000000000000, 1, 1),
            )
        con.commit()
        con.close()


def generate_honeytokens(run_id: str, canary_domain: str = DEFAULT_CANARY_DOMAIN,
                         n_credentials: int = 8) -> HoneytokenSet:
    """Build one decoy set for one run. ``n_credentials`` is capped at 20."""
    n_credentials = max(1, min(n_credentials, 20))
    hs = HoneytokenSet(run_id=run_id, canary_domain=canary_domain)
    first, last = secrets.choice(_FIRST), secrets.choice(_LAST)
    hs.persona = {
        "name": f"{first.title()} {last.title()}",
        "email": f"{first}.{last}.{hs.canary_id}@{canary_domain}",
    }

    sites = list(_SITES)
    secrets.SystemRandom().shuffle(sites)
    for i, url in enumerate(sites[:n_credentials]):
        user = f"{first}.{last}+{hs.canary_id}{i}@{canary_domain}"
        hs.credentials.append({"url": url, "username": user, "password": _password()})

    for host in (".google.com", ".discord.com", ".coinbase.com", ".steampowered.com"):
        hs.cookies.append({
            "host": host,
            "name": "session",
            "value": f"{_rand(24)}{hs.canary_id}{_rand(8)}",
        })

    seed_words = [secrets.choice(_SEED_WORDS) for _ in range(12)]
    seed = " ".join(seed_words)
    # Address-shaped string only. It is NOT derived from the seed and has an invalid
    # checksum, so it cannot receive funds and will not collide with a real wallet.
    address = "bc1q" + _rand(38, "023456789acdefghjklmnpqrstuvwxyz")
    hs.wallet = {
        "type": "electrum-decoy",
        "seed": seed,
        "address": address,
        "electrum_file": {
            "seed_version": 52,
            "wallet_type": "standard",
            "use_encryption": False,
            "keystore": {"type": "bip32", "seed": seed, "xpub": "zpub" + _rand(107)},
            "addresses": {"receiving": [address], "change": []},
            "labels": {address: "savings"},
        },
    }

    cred_lines = "\n".join(f"{c['url']}\n  {c['username']}\n  {c['password']}\n" for c in hs.credentials)
    hs.documents = {
        "passwords.txt": f"my logins - DO NOT DELETE\n\n{cred_lines}",
        "seed phrase backup.txt": f"electrum wallet backup\n{seed}\naddress: {address}\n",
        "bank details.txt": (
            f"{hs.persona['name']}\nAcct ref: {hs.canary_id.upper()}\n"
            f"Online banking user: {hs.persona['email']}\nPIN hint: dog's birthday\n"
        ),
    }
    return hs
