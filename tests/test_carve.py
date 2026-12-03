from pathlib import Path

from ids_ips.carve import carve_signature_payloads
from ids_ips.config import load_config
from ids_ips.frames import tcp_frame
from ids_ips.pcap import parse_frame

ROOT = Path(__file__).resolve().parents[1]


def test_signature_payload_is_carved_for_triage(tmp_path):
    frame = tcp_frame(
        src_mac="02:00:00:00:00:10",
        dst_mac="02:00:00:00:00:20",
        src_ip="203.0.113.11",
        dst_ip="198.51.100.20",
        src_port=1234,
        dst_port=80,
        flags=0x10,
        payload=b"CDS_LAB_BEACON",
    )
    packet = parse_frame(frame, 1.0)
    handoff = carve_signature_payloads([packet], load_config(ROOT / "configs" / "lab.json"), tmp_path)
    assert handoff["schema"] == "defense-handoff-v1"
    assert len(handoff["files"]) == 1
    assert b"CDS_LAB_BEACON" in open(handoff["files"][0], "rb").read()
