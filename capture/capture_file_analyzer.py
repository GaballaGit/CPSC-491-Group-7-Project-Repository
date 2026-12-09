"""Run signature detection over a saved packet capture file.

This is offline analysis of an existing .pcap/.pcapng file. It does not
capture live traffic, use AI/ML, or block anything.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from scapy.utils import rdpcap

from capture.network_event_adapter import packet_to_network_event
from detection.signature_detector import detect
from models.detection_result import DetectionResult
from models.network_event import NetworkEvent

# Keep the desktop app responsive: analysis runs on the UI thread.
MAX_PACKETS = 5000


class CaptureFileError(Exception):
    """Raised when a capture file cannot be read as a packet capture."""


@dataclass(frozen=True)
class PacketAnalysis:
    """One packet from the capture and what the detector decided about it."""

    number: int
    event: NetworkEvent | None
    result: DetectionResult | None

    @property
    def flagged(self) -> bool:
        return self.result is not None and self.result.detected

    @property
    def skipped(self) -> bool:
        """True when the adapter could not convert the packet (non-IP, etc.)."""
        return self.event is None


@dataclass(frozen=True)
class CaptureAnalysis:
    """Summary of a capture file run through the signature detector."""

    path: Path
    packets: list[PacketAnalysis] = field(default_factory=list)
    truncated: bool = False

    @property
    def packets_read(self) -> int:
        return len(self.packets)

    @property
    def flagged(self) -> list[PacketAnalysis]:
        return [packet for packet in self.packets if packet.flagged]

    @property
    def clean_count(self) -> int:
        return sum(
            1 for packet in self.packets if not packet.skipped and not packet.flagged
        )

    @property
    def skipped_count(self) -> int:
        return sum(1 for packet in self.packets if packet.skipped)

    def summary_text(self) -> str:
        text = (
            f"{self.packets_read} packets read, {len(self.flagged)} flagged, "
            f"{self.clean_count} clean"
        )
        if self.skipped_count:
            text += f", {self.skipped_count} not analyzed (unsupported protocol)"
        if self.truncated:
            text += f" (stopped at the first {MAX_PACKETS} packets)"
        return text


def analyze_capture_file(path: str | Path) -> CaptureAnalysis:
    """Read a capture file and run every packet through the signature rules."""
    capture_path = Path(path)
    if not capture_path.is_file():
        raise CaptureFileError(f"File not found: {capture_path}")

    try:
        # Read one extra packet so we know whether the file was cut short.
        packets = rdpcap(str(capture_path), count=MAX_PACKETS + 1)
    except Exception as error:  # Scapy raises several unrelated types here.
        raise CaptureFileError(
            f"{capture_path.name} is not a readable .pcap or .pcapng file."
        ) from error

    truncated = len(packets) > MAX_PACKETS
    analyses = []
    for number, packet in enumerate(packets[:MAX_PACKETS], start=1):
        event = packet_to_network_event(packet)
        result = detect(event) if event is not None else None
        analyses.append(PacketAnalysis(number=number, event=event, result=result))

    return CaptureAnalysis(path=capture_path, packets=analyses, truncated=truncated)
