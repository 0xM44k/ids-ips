from pathlib import Path

from ids_ips.config import load_config
from ids_ips.run import inspect

ROOT = Path(__file__).resolve().parents[1]


def test_public_dns_lookups_are_not_treated_as_a_scan():
    report = inspect(ROOT / "data" / "wireshark-dns.cap", load_config(ROOT / "configs" / "lab.json"), reader="native")
    assert report["packet_count"] == 38
    assert report["enforcement"]["active_blocks"] == []
    assert report["elapsed_seconds"] >= 0
