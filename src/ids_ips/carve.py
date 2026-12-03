"""Save signature payloads so static triage can read them."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ids_ips.types import Packet


def carve_signature_payloads(packets: list[Packet], config: dict[str, Any], destination: str | Path) -> dict[str, object]:
    root = Path(destination)
    root.mkdir(parents=True, exist_ok=True)
    files: list[str] = []
    for index, packet in enumerate(packets):
        payload = packet.payload or b""
        if not payload:
            continue
        for signature in config["ids"]["signatures"]:
            needle = signature.encode("utf-8")
            if needle and needle in payload:
                path = root / f"carve-{index}.bin"
                path.write_bytes(payload)
                files.append(str(path))
                break
    handoff = {"schema": "defense-handoff-v1", "source": "ids-ips", "files": files}
    (root / "handoff.json").write_text(json.dumps(handoff, indent=2), encoding="utf-8")
    return handoff
