"""Security review F-06 (1.132): the syslog receiver's limit counts messages, not datagrams; a datagram carries at most
MAX_LINES; and too many senders lets the quiet ones go rather than forgetting everyone's count."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rollcall" / "app"))
import syslogrx  # noqa: E402


def test_limits_count_messages():
    got = []
    rx = syslogrx.Receiver(lambda ip, m: got.append((ip, m["msg"])), rate=10)
    many = b"\n".join(b"<13>Jan 1 00:00:00 PC01 app: line %d" % i for i in range(50))
    rx.datagram_received(many, ("192.168.1.20", 514))
    assert len(got) == 10 and rx.dropped == 40          # was: all 50 for one token
    rx.datagram_received(b"<13>Jan 1 00:00:00 PC01 app: more", ("192.168.1.20", 514))
    assert len(got) == 10                               # nothing left this second


def test_at_most_max_lines_from_one_datagram():
    got = []
    rx = syslogrx.Receiver(lambda ip, m: got.append(m), rate=1000)
    rx.datagram_received(b"\n".join(b"<13>x: %d" % i for i in range(100)), ("192.168.1.21", 514))
    assert len(got) == rx.MAX_LINES


def test_many_senders_dont_reset_a_busy_one():
    rx = syslogrx.Receiver(lambda ip, m: None, rate=5)
    rx.MAX_SENDERS = 50
    for i in range(200):
        rx.datagram_received(b"<13>busy", ("192.168.1.30", 514))   # keeps sending, past its allowance
        rx.datagram_received(b"<13>x", ("10.0.%d.%d" % (i // 250, i % 250), 514))
    assert len(rx.buckets) <= 50 and "192.168.1.30" in rx.buckets  # was: every sender forgotten at 2,000
    before = rx.dropped
    rx.datagram_received(b"<13>busy", ("192.168.1.30", 514))
    assert rx.dropped == before + 1                                # still held to its limit
