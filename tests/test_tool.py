import json
from pathlib import Path

from ids_ips.config import load_config
from ids_ips.errors import ConfigError
from ids_ips.demo import SCANNER, demo_frames
from ids_ips.pcap import write_pcap
from ids_ips.run import inspect


ROOT = Path(__file__).resolve().parents[1]


def test_scanner_is_blocked_only_in_the_simulator(tmp_path):
    pcap = tmp_path / "demo.pcap"
    write_pcap(pcap, demo_frames())
    report = inspect(pcap, load_config(ROOT / "configs" / "lab.json"), reader="native", exercise_rollback=True)
    assert report["reader"] == "native"
    assert report["packet_count"] > 0
    assert SCANNER in report["enforcement"]["active_blocks"]
    assert report["enforcement"]["executed"] is False
    assert report["after_rollback"]["active_blocks"] == []
    assert all(item["detector"] == "ids" for item in report["decisions"])


def test_live_capture_is_refused(tmp_path):
    path = tmp_path / "live.json"
    path.write_text('{"live_capture": true}\n', encoding="utf-8")
    try:
        load_config(path)
    except ConfigError as exc:
        assert "not available" in str(exc)
    else:
        raise AssertionError("live capture was accepted")
