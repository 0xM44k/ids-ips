# IDS / IPS

Replays a PCAP and can record a simulated block for a SYN scan. Allowlisted addresses are skipped, block lifetime is capped, and rollback clears the simulated rule. The host firewall is not changed. Rendered `iptables` and `nft` lines are text in the report.

Public captures:

| Capture | Packets | Blocks |
| --- | ---: | --- |
| Wireshark `dns.cap` | 38 | none |
| HTTP small-file example | 43 | none |

`dns.cap` is from the Wireshark sample captures. `http-small.pcap` is from the BruteShark example set.

```text
python -m ids_ips demo.pcap --config configs/lab.json --reader native --exercise-rollback --out report.json
python -m pytest
```

Set `PYTHONPATH=src` if the package is not installed. `--reader scapy` works when Scapy is installed.
