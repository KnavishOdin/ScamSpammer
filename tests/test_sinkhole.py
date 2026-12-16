import socket
import struct

from scamspammer.sandbox.sinkhole import _http_host, build_dns_answer, parse_qname


def _query(name: str, qtype: int = 1) -> bytes:
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"
    return b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + q + struct.pack("!HH", qtype, 1)


def test_dns_resolves_everything_to_sinkhole():
    pkt = _query("panel.evil.top")
    assert parse_qname(pkt)[:2] == ("panel.evil.top", 1)
    ans = build_dns_answer(pkt, "10.66.0.2")
    assert ans[:2] == b"\x12\x34"
    assert struct.unpack("!H", ans[6:8])[0] == 1
    assert ans.endswith(socket.inet_aton("10.66.0.2"))


def test_dns_aaaa_gets_empty_answer():
    ans = build_dns_answer(_query("x.evil.top", 28), "10.66.0.2")
    assert struct.unpack("!H", ans[6:8])[0] == 0


def test_http_host():
    assert _http_host(b"POST /gate HTTP/1.1\r\nHost: panel.evil.top\r\n\r\n") == "panel.evil.top"
