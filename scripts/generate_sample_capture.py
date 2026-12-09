"""Generate the synthetic sample capture used by the Capture Analysis demo.

Writes five packets using documentation-only IP ranges (RFC 5737):

    1. TCP to port 23 (Telnet)   -> flagged by the signature rules
    2. TCP to port 21 (FTP)      -> flagged
    3. TCP to port 443 (HTTPS)   -> clean
    4. UDP to port 23            -> clean (rules match TCP only)
    5. ICMP echo request         -> clean

Usage (from the repository root):
    uv run python scripts/generate_sample_capture.py [output.pcap]
"""

from __future__ import annotations

import sys
from pathlib import Path

from scapy.all import ICMP, IP, TCP, UDP, Ether, Raw, wrpcap

DEFAULT_OUTPUT = (
    Path(__file__).resolve().parent.parent / "frontend" / "data" / "sample_capture.pcap"
)

# 2026-09-17T18:50:00Z, then one second apart, so the file is reproducible.
START_TIME = 1789671000.0


# Locally administered MACs so Scapy never looks up real hardware addresses.
LINK = {"src": "02:00:00:00:00:01", "dst": "02:00:00:00:00:02"}


def build_packets() -> list:
    flows = [
        IP(src="203.0.113.50", dst="192.0.2.10") / TCP(sport=51000, dport=23, flags="S"),
        IP(src="198.51.100.77", dst="192.0.2.10") / TCP(sport=51001, dport=21, flags="S"),
        IP(src="192.0.2.30", dst="203.0.113.80") / TCP(sport=51002, dport=443, flags="S"),
        IP(src="203.0.113.51", dst="192.0.2.10") / UDP(sport=51003, dport=23) / Raw(b"probe"),
        IP(src="198.51.100.20", dst="192.0.2.10") / ICMP(type=8),
    ]
    packets = [Ether(**LINK) / flow for flow in flows]
    for offset, packet in enumerate(packets):
        packet.time = START_TIME + offset
    return packets


def main(argv: list[str]) -> int:
    output = Path(argv[1]) if len(argv) > 1 else DEFAULT_OUTPUT
    output.parent.mkdir(parents=True, exist_ok=True)
    wrpcap(str(output), build_packets())
    print(f"Wrote synthetic sample capture: {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
