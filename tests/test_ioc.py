import json

from scamspammer.ioc import extract_from_run, extract_from_sample, extract_from_text, to_csv, to_stix
from scamspammer.ioc.extractor import IOCSet

# Real, checksum-valid example addresses from public documentation.
BTC_LEGACY = "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2"
BTC_BECH32 = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"


def _types(iocs: IOCSet) -> dict:
    out = {}
    for i in iocs:
        out.setdefault(i.type, set()).add(i.value)
    return out


def test_extract_text_core_types():
    text = (
        "connect hxxps://panel[.]evil[.]top/gate.php and 45.155.205.233 and 10.0.0.1 "
        f"pay {BTC_LEGACY} or {BTC_BECH32} or 0x52908400098527886E0F7030069857D2E4169EE7 "
        "bot 6123456789:AAH-abcdefghijklmnopqrstuvwxyz01234 "
        "https://discord.com/api/webhooks/123456789/abcDEF_ghi "
        "update via www.microsoft.com and kernel32.dll"
    )
    t = _types(extract_from_text(text, "t"))
    assert "https://panel.evil.top/gate.php" in t["url"]
    assert "panel.evil.top" in t["domain"]
    assert t["ipv4"] == {"45.155.205.233"}  # private IP dropped
    assert t["btc"] == {BTC_LEGACY, BTC_BECH32}
    assert "eth" in t and "telegram_bot" in t and "discord_webhook" in t
    assert not any("microsoft" in d for d in t["domain"])


def test_invalid_btc_checksums_are_dropped():
    t = _types(extract_from_text("1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN3 bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdz", "t"))
    assert "btc" not in t


def test_extract_from_sample_static(tmp_path):
    s = tmp_path / "s.bin"
    s.write_bytes(b"MZ\x00\x00" + "c2.badhost.xyz".encode("utf-16le") + b"\x00http://203.0.113.50:8080/upload\x00")
    t = _types(extract_from_sample(s))
    assert "c2.badhost.xyz" in t["domain"]
    assert "sha256" in t and "md5" in t


def test_extract_from_run_excludes_honeytokens(tmp_path):
    run = tmp_path / "run"
    (run / "sinkhole/captures").mkdir(parents=True)
    (run / "victim_home.honeytokens.json").write_text(json.dumps({
        "markers": ["alex+zz@canary.test"], "credentials": [{"url": "https://www.paypal.com/signin"}],
        "wallet": {"address": "bc1qdecoy"}, "canary_domain": "canary.test"}))
    (run / "report.json").write_text(json.dumps({"sample": {"sha256": "a" * 64, "sha1": "b" * 40, "md5": "c" * 32}}))
    events = [
        {"kind": "dns", "action": "query", "target": "panel.evil.top", "source": "sinkhole", "ts": "", "detail": {}},
        {"kind": "network", "action": "connect", "target": "panel.evil.top", "source": "sinkhole", "ts": "",
         "detail": {"http_host": "panel.evil.top", "http_request_line": "POST /gate.php HTTP/1.1", "capture": "00001.bin"}},
        {"kind": "exfil", "action": "honeytoken_sent", "target": "00001.bin", "source": "sinkhole", "ts": "",
         "detail": {"markers": ["alex+zz@canary.test"]}},
    ]
    (run / "events.jsonl").write_text("\n".join(json.dumps(e) for e in events))
    (run / "sinkhole/sinkhole.jsonl").write_text(json.dumps(
        {"type": "tcp", "port": 80, "http_host": "panel.evil.top", "capture": "00001.bin"}))
    (run / "sinkhole/captures/00001.bin").write_bytes(
        b"POST /gate.php HTTP/1.1\r\nHost: panel.evil.top\r\n\r\nlogin=alex+zz@canary.test&wallet=bc1qdecoy")
    iocs = extract_from_run(run)
    t = _types(iocs)
    assert "panel.evil.top" in t["domain"]
    assert "http://panel.evil.top/gate.php" in t["url"]
    assert "email" not in t  # the decoy email is not reported as an IOC
    panel = [i for i in iocs if i.type == "domain" and i.value == "panel.evil.top"][0]
    assert "received stolen honeytoken data" in panel.context


def test_exports():
    iocs = extract_from_text(f"evil.top 45.155.205.233 {BTC_LEGACY}", "t")
    csv = to_csv(iocs)
    assert csv.splitlines()[0] == "type,value,defanged,sources,context"
    assert "evil[.]top" in csv
    bundle = json.loads(to_stix(iocs, sha256="a" * 64))
    assert bundle["type"] == "bundle"
    types = [o["type"] for o in bundle["objects"]]
    assert types.count("indicator") == 3 and types.count("relationship") == 3
    patterns = {o["pattern"] for o in bundle["objects"] if o["type"] == "indicator"}
    assert "[domain-name:value = 'evil.top']" in patterns
