"""Replay IDS: scans, ICMP rate, and literal lab signatures."""

from __future__ import annotations

from typing import Any

from ids_ips.types import Packet, Proposal
from ids_ips.window import RateTable, UniqueWindow

SYN = 0x02
ACK = 0x10


def detect(packets: list[Packet], config: dict[str, Any]) -> tuple[list[Proposal], dict[str, object]]:
    options = config["ids"]
    ports = UniqueWindow(options["window_seconds"], options["max_sources"])
    icmp = RateTable(options["window_seconds"], options["max_sources"])
    signatures = [(index, item.encode("utf-8")) for index, item in enumerate(options["signatures"])]
    proposals: list[Proposal] = []
    scanned: set[str] = set()
    icmp_sources: set[str] = set()
    signed: set[tuple[str, int]] = set()
    for packet in packets:
        source = packet.src_ip
        if source is None or packet.ip_proto is None:
            continue
        if (
            packet.tcp_flags is not None
            and packet.dst_port is not None
            and packet.tcp_flags & SYN
            and not packet.tcp_flags & ACK
            and source not in scanned
        ):
            unique = ports.add(packet.timestamp, source, packet.dst_port)
            if unique >= options["port_scan_unique_ports"]:
                scanned.add(source)
                proposals.append(
                    Proposal(
                        detector="ids",
                        action=options["scan_action"],
                        target=source,
                        severity="high",
                        reason="unique SYN destination ports exceeded the window threshold",
                        ttl_seconds=float(options["block_ttl_seconds"]),
                        evidence={"unique_ports": unique, "window_seconds": options["window_seconds"]},
                    )
                )
        if packet.icmp_type == 8 and source not in icmp_sources:
            rate = icmp.add(packet.timestamp, source)
            if rate > options["icmp_pps"]:
                icmp_sources.add(source)
                proposals.append(
                    Proposal(
                        detector="ids",
                        action="rate_limit",
                        target=source,
                        severity="medium",
                        reason="ICMP echo rate exceeded the window threshold",
                        ttl_seconds=float(options["block_ttl_seconds"]),
                        pps=float(options["icmp_pps"]),
                        evidence={"icmp_packets": rate},
                    )
                )
        for index, signature in signatures:
            if (source, index) in signed or not signature or signature not in packet.payload:
                continue
            signed.add((source, index))
            proposals.append(
                Proposal(
                    detector="ids",
                    action=options["signature_action"],
                    target=source,
                    severity="medium",
                    reason="configured literal signature matched a payload",
                    ttl_seconds=float(options["block_ttl_seconds"]),
                    evidence={"signature_index": index},
                )
            )
    return proposals, {
        "tracking_truncated": ports.truncated or icmp.truncated,
        "scan_sources": sorted(scanned),
        "signature_hits": len(signed),
    }
