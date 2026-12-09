"""Capture file -> network event -> signature detection, without the GUI."""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest
from scapy.all import ARP, IP, TCP, Ether, wrpcap

from capture import capture_file_analyzer
from capture.capture_file_analyzer import CaptureFileError, analyze_capture_file

REPO_ROOT = Path(__file__).resolve().parent.parent
SAMPLE_CAPTURE = REPO_ROOT / "frontend" / "data" / "sample_capture.pcap"
LINK = {"src": "02:00:00:00:00:01", "dst": "02:00:00:00:00:02"}


def load_generator():
    spec = importlib.util.spec_from_file_location(
        "generate_sample_capture", REPO_ROOT / "scripts" / "generate_sample_capture.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_sample_capture_flags_only_telnet_and_ftp() -> None:
    analysis = analyze_capture_file(SAMPLE_CAPTURE)

    assert analysis.packets_read == 5
    assert analysis.clean_count == 3
    assert analysis.skipped_count == 0
    assert [
        (p.event.protocol, p.event.destination_port, p.result.threat_type)
        for p in analysis.flagged
    ] == [("TCP", 23, "suspicious_telnet"), ("TCP", 21, "suspicious_ftp")]
    assert analysis.summary_text() == "5 packets read, 2 flagged, 3 clean"


def test_committed_sample_matches_generator(tmp_path: Path) -> None:
    output = tmp_path / "regenerated.pcap"
    load_generator().main(["generate_sample_capture.py", str(output)])

    assert output.read_bytes() == SAMPLE_CAPTURE.read_bytes()


def test_sample_uses_documentation_ip_ranges_only() -> None:
    import ipaddress

    documentation = [
        ipaddress.ip_network(net)
        for net in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
    ]
    for packet in analyze_capture_file(SAMPLE_CAPTURE).packets:
        for address in (packet.event.src_ip, packet.event.dest_ip):
            ip = ipaddress.ip_address(address)
            assert any(ip in net for net in documentation), address


def test_non_ip_packets_are_counted_as_not_analyzed(tmp_path: Path) -> None:
    capture = tmp_path / "mixed.pcap"
    wrpcap(
        str(capture),
        [
            Ether(**LINK) / ARP(psrc="192.0.2.1", pdst="192.0.2.2"),
            Ether(**LINK) / IP(src="192.0.2.1", dst="192.0.2.2") / TCP(dport=21),
        ],
    )

    analysis = analyze_capture_file(capture)

    assert analysis.packets_read == 2
    assert analysis.skipped_count == 1
    assert len(analysis.flagged) == 1
    assert analysis.clean_count == 0
    assert "1 not analyzed" in analysis.summary_text()


def test_empty_capture_reads_zero_packets(tmp_path: Path) -> None:
    capture = tmp_path / "empty.pcap"
    wrpcap(str(capture), [])

    analysis = analyze_capture_file(capture)

    assert analysis.packets_read == 0
    assert analysis.summary_text() == "0 packets read, 0 flagged, 0 clean"


def test_non_capture_file_raises_capture_file_error(tmp_path: Path) -> None:
    not_a_capture = tmp_path / "notes.pcap"
    not_a_capture.write_text("this is not a packet capture", encoding="utf-8")

    with pytest.raises(CaptureFileError, match="not a readable"):
        analyze_capture_file(not_a_capture)


def test_zero_byte_file_raises_capture_file_error(tmp_path: Path) -> None:
    zero = tmp_path / "zero.pcap"
    zero.write_bytes(b"")

    with pytest.raises(CaptureFileError):
        analyze_capture_file(zero)


def test_missing_file_raises_capture_file_error(tmp_path: Path) -> None:
    with pytest.raises(CaptureFileError, match="File not found"):
        analyze_capture_file(tmp_path / "missing.pcap")


def test_large_capture_stops_at_packet_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(capture_file_analyzer, "MAX_PACKETS", 3)
    capture = tmp_path / "large.pcap"
    wrpcap(
        str(capture),
        [Ether(**LINK) / IP(src="192.0.2.1", dst="192.0.2.2") / TCP(dport=80)] * 5,
    )

    analysis = analyze_capture_file(capture)

    assert analysis.packets_read == 3
    assert analysis.truncated
    assert "stopped at the first 3 packets" in analysis.summary_text()
