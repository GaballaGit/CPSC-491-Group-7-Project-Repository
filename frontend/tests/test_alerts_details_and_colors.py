"""Headless tests for the Alerts screen details panel and severity row colors (SCRUM-100)."""

from __future__ import annotations

import pytest

from frontend.alerts import (
    ALERT_DETAIL_FIELDS,
    SEVERITY_ROW_COLORS,
    AlertsFrame,
    alert_detail_rows,
    format_confidence,
    severity_row_tags,
)
from frontend.services.mock_ids_service import MockIDSService
from frontend.tests.test_alerts_workflow import review_screen


def select(state, alert_id: str) -> None:
    state.tree.selected = (alert_id,)
    AlertsFrame._on_alert_selected(state, None)


def details(state) -> dict[str, str]:
    return {label: var.get() for label, var in state.detail_vars.items()}


# Equivalence Partitioning - Colored Severities
@pytest.mark.parametrize("severity", ("High", "Medium", "Low"))
def test_each_severity_gets_its_own_row_tag(severity: str) -> None:
    assert severity_row_tags(severity) == (severity,)
    assert set(SEVERITY_ROW_COLORS[severity]) == {"background", "foreground"}


# Equivalence Partitioning - Uncolored Severities
@pytest.mark.parametrize("severity", ("Normal", "", "critical"))
def test_other_severities_get_no_row_tag(severity: str) -> None:
    assert severity_row_tags(severity) == ()


def test_alerts_table_rows_are_tagged_by_severity() -> None:
    state = review_screen()
    AlertsFrame.refresh(state)

    assert state.tree.tags == {
        "ALT-001": ("Medium",),
        "ALT-002": ("High",),
        "ALT-003": ("Low",),
    }


# Acceptance Criteria - Selecting An Alert Shows All Its Fields
def test_selecting_alt_002_shows_every_field() -> None:
    state = review_screen()
    AlertsFrame.refresh(state)

    select(state, "ALT-002")

    assert details(state) == {
        "Alert ID": "ALT-002",
        "Time": "2026-09-17T18:35:00",
        "Source IP": "198.51.100.42",
        "Threat type": "Brute Force Pattern",
        "Severity": "High",
        "Detection method": "Mock anomaly",
        "Confidence": "94%",
        "Description": "Sample alert showing repeated failed authentication attempts.",
    }


def test_details_panel_lists_fields_in_ticket_order() -> None:
    alert = MockIDSService().get_alerts()[0]

    labels = [label for label, _text in alert_detail_rows(alert)]

    assert labels == [label for label, _key in ALERT_DETAIL_FIELDS]
    assert len(labels) == 8


# State Transition - Selected, Cleared, Filtered Away
def test_details_clear_when_selection_is_cleared() -> None:
    state = review_screen()
    AlertsFrame.refresh(state)
    select(state, "ALT-001")

    state.tree.selected = ()
    AlertsFrame._on_alert_selected(state, None)

    assert set(details(state).values()) == {""}


def test_details_clear_when_filter_hides_the_selected_alert() -> None:
    state = review_screen()
    AlertsFrame.refresh(state)
    state.severity_filter_var.set("High")
    AlertsFrame.refresh(state)
    select(state, "ALT-002")

    state.severity_filter_var.set("Low")
    AlertsFrame.refresh(state)

    assert set(details(state).values()) == {""}
    assert list(state.tree.rows) == ["ALT-003"]


# Error Guessing - Missing Fields
def test_missing_fields_show_a_dash_instead_of_blank() -> None:
    rows = dict(alert_detail_rows({"alert_id": "CAP-001", "severity": "Medium"}))

    assert rows["Alert ID"] == "CAP-001"
    assert rows["Severity"] == "Medium"
    assert rows["Source IP"] == "—"
    assert rows["Confidence"] == "—"
    assert rows["Description"] == "—"


# Boundary Value Analysis - Confidence 0 And 1
@pytest.mark.parametrize(("confidence", "expected"), ((0, "0%"), (1, "100%"), (None, "")))
def test_confidence_boundaries(confidence: float | None, expected: str) -> None:
    assert format_confidence(confidence) == expected


def _relative_luminance(hex_color: str) -> float:
    channels = [int(hex_color[i:i + 2], 16) / 255 for i in (1, 3, 5)]
    linear = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in channels]
    return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2]


# Dark Mode - Text Contrast
@pytest.mark.parametrize("severity", ("High", "Medium", "Low"))
def test_row_colors_stay_readable_in_dark_mode(severity: str) -> None:
    colors = SEVERITY_ROW_COLORS[severity]
    lighter, darker = sorted(
        (_relative_luminance(colors["background"]), _relative_luminance(colors["foreground"])),
        reverse=True,
    )
    # WCAG AA contrast for normal text.
    assert (lighter + 0.05) / (darker + 0.05) >= 4.5
