from pathlib import Path

from ids_ips.config import load_config
from ids_ips.run import inspect

ROOT = Path(__file__).resolve().parents[1]


def test_public_http_file_download_is_not_a_scan():
    report = inspect(ROOT / "data" / "http-small.pcap", load_config(ROOT / "configs" / "lab.json"), reader="native")
    assert report["packet_count"] > 0
    assert report["enforcement"]["active_blocks"] == []
    assert report["enforcement"]["executed"] is False
