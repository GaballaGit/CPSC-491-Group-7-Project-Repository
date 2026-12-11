"""Headless tests: capture file -> alerts in the service and the Capture Analysis page."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from frontend.capture_analysis import CaptureAnalysisFrame
from frontend.demo_preflight import check_demo_data
from frontend.services.mock_ids_service import SAMPLE_CAPTURE_PATH, MockIDSService


class FakeVar:
    def __init__(self, value: str = "") -> None:
        self.value = value

    def get(self) -> str:
        return self.value

    def set(self, value: str) -> None:
        self.value = value


class FakeTree:
    def __init__(self) -> None:
        self.rows: dict[str, tuple] = {}
        self.tags: dict[str, tuple] = {}

    def get_children(self) -> tuple[str, ...]:
        return tuple(self.rows)

    def delete(self, item: str) -> None:
        del self.rows[item]

    def insert(self, _parent, _position, *, iid, values, tags=()) -> None:
        self.rows[iid] = values
        self.tags[iid] = tags


def capture_screen(service: MockIDSService | None = None) -> SimpleNamespace:
    return SimpleNamespace(
        service=service or MockIDSService(),
        tree=FakeTree(),
        source_var=FakeVar("Source: no capture loaded"),
        summary_var=FakeVar("Load a capture file to run signature detection."),
    )


def test_sample_capture_adds_two_signature_alerts() -> None:
    service = MockIDSService()

    result = service.load_capture_file(SAMPLE_CAPTURE_PATH)

    assert result["summary"] == "5 packets read, 2 flagged, 3 clean"
    assert result["source"] == "Capture file (synthetic sample)"
    assert result["alert_ids"] == ["CAP-001", "CAP-002"]

    capture_alerts = [a for a in service.get_alerts() if a["alert_id"].startswith("CAP-")]
    assert [(a["threat_type"], a["severity"], a["source_ip"]) for a in capture_alerts] == [
        ("Suspicious Telnet", "Medium", "203.0.113.50"),
        ("Suspicious FTP", "Medium", "198.51.100.77"),
    ]
    for alert in capture_alerts:
        assert alert["detection_method"] == "Signature rule"
        assert alert["confidence"] is None
        assert alert["data_source"] == "Capture file (synthetic sample)"


def test_mock_alerts_are_kept_and_dashboard_counts_include_detections() -> None:
    service = MockIDSService()
    before = service.get_dashboard_summary()

    service.load_capture_file(SAMPLE_CAPTURE_PATH)
    after = service.get_dashboard_summary()

    alert_ids = [alert["alert_id"] for alert in service.get_alerts()]
    assert alert_ids[:3] == ["ALT-001", "ALT-002", "ALT-003"]
    assert after["active_alert_count"] == before["active_alert_count"] + 2
    assert after["severity_counts"]["Medium"] == before["severity_counts"]["Medium"] + 2
    assert len(service.get_logs()) == 5


def test_reloading_replaces_capture_alerts_with_new_ids() -> None:
    service = MockIDSService()
    service.load_capture_file(SAMPLE_CAPTURE_PATH)

    second = service.load_capture_file(SAMPLE_CAPTURE_PATH)

    assert second["alert_ids"] == ["CAP-003", "CAP-004"]
    assert service.get_dashboard_summary()["active_alert_count"] == 5


def test_capture_alert_can_be_reviewed_with_capture_source() -> None:
    service = MockIDSService()
    service.load_capture_file(SAMPLE_CAPTURE_PATH)

    review = service.review_alert(
        "CAP-001", "False positive", "Lab Telnet test traffic.", "Jim Alvarez"
    )

    assert review["status"] == "Closed"
    assert review["data_source"] == "Capture file (synthetic sample)"


def test_mock_alert_reviews_still_use_mock_source() -> None:
    service = MockIDSService()
    service.load_capture_file(SAMPLE_CAPTURE_PATH)

    review = service.review_alert("ALT-001", "False positive", "Known scanner.", "Jim")

    assert review["data_source"] == "Mock/Synthetic"


def test_other_capture_files_are_labelled_by_file_name(tmp_path: Path) -> None:
    copy = tmp_path / "lab_traffic.pcap"
    copy.write_bytes(SAMPLE_CAPTURE_PATH.read_bytes())

    result = MockIDSService().load_capture_file(copy)

    assert result["source"] == "Capture file: lab_traffic.pcap"


def test_unreadable_file_raises_value_error_and_keeps_alerts(tmp_path: Path) -> None:
    service = MockIDSService()
    service.load_capture_file(SAMPLE_CAPTURE_PATH)
    bad = tmp_path / "bad.pcap"
    bad.write_text("not a capture", encoding="utf-8")

    with pytest.raises(ValueError, match="not a readable"):
        service.load_capture_file(bad)

    assert service.get_dashboard_summary()["active_alert_count"] == 5


def test_page_shows_summary_and_marks_flagged_rows() -> None:
    state = capture_screen()

    assert CaptureAnalysisFrame.load_capture(state, SAMPLE_CAPTURE_PATH) is True

    assert state.summary_var.get() == "5 packets read, 2 flagged, 3 clean"
    assert state.source_var.get() == "Source: Capture file (synthetic sample)"
    assert len(state.tree.rows) == 5
    results = [values[6] for values in state.tree.rows.values()]
    assert results == ["Flagged", "Flagged", "Clean", "Clean", "Clean"]
    assert state.tree.tags["packet-1"] == ("flagged",)
    assert state.tree.tags["packet-3"] == ()
    assert state.tree.rows["packet-1"][8] == "CAP-001"


def test_page_reports_error_without_crashing_or_clearing_table(tmp_path: Path) -> None:
    state = capture_screen()
    CaptureAnalysisFrame.load_capture(state, SAMPLE_CAPTURE_PATH)
    bad = tmp_path / "bad.pcap"
    bad.write_text("not a capture", encoding="utf-8")

    with patch("frontend.capture_analysis.messagebox.showerror") as showerror:
        assert CaptureAnalysisFrame.load_capture(state, bad) is False

    showerror.assert_called_once()
    assert "not a readable" in showerror.call_args.args[1]
    assert state.summary_var.get() == "Capture not loaded"
    assert len(state.tree.rows) == 5


def test_cancelled_file_dialog_changes_nothing() -> None:
    state = capture_screen()
    state._CAPTURE_FILE_TYPES = CaptureAnalysisFrame._CAPTURE_FILE_TYPES
    state.load_capture = lambda path: pytest.fail("should not load")

    with patch("frontend.capture_analysis.filedialog.askopenfilename", return_value=""):
        CaptureAnalysisFrame._choose_capture_file(state)

    assert state.summary_var.get() == "Load a capture file to run signature detection."


def test_demo_preflight_still_passes() -> None:
    assert check_demo_data()["alert_count"] == 3


def _relative_luminance(hex_color: str) -> float:
    channels = [int(hex_color[i:i + 2], 16) / 255 for i in (1, 3, 5)]
    linear = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in channels]
    return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2]


def test_flagged_rows_set_readable_text_color_for_dark_mode() -> None:
    colors = CaptureAnalysisFrame._FLAGGED_ROW_COLORS
    assert set(colors) == {"background", "foreground"}

    lighter, darker = sorted(
        (_relative_luminance(colors["background"]), _relative_luminance(colors["foreground"])),
        reverse=True,
    )
    # WCAG AA contrast for normal text.
    assert (lighter + 0.05) / (darker + 0.05) >= 4.5
