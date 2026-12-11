"""Headless tests for the Alerts screen severity filter (SCRUM-100)."""

from __future__ import annotations

from unittest.mock import patch

import pytest

from frontend.alerts import SEVERITY_FILTERS, AlertsFrame, filter_alerts_by_severity
from frontend.services.mock_ids_service import MockIDSService
from frontend.tests.test_alerts_workflow import review_screen


# Equivalence Partitioning - One Class Per Filter Option
@pytest.mark.parametrize(
    ("severity", "expected_ids"),
    (
        ("All", ["ALT-001", "ALT-002", "ALT-003"]),
        ("High", ["ALT-002"]),
        ("Medium", ["ALT-001"]),
        ("Low", ["ALT-003"]),
    ),
)
def test_filter_returns_only_matching_alerts(severity: str, expected_ids: list[str]) -> None:
    alerts = MockIDSService().get_alerts()

    result = filter_alerts_by_severity(alerts, severity)

    assert [alert["alert_id"] for alert in result] == expected_ids


def test_filter_options_match_ticket_scope() -> None:
    assert SEVERITY_FILTERS == ("All", "High", "Medium", "Low")


# Error Guessing - Empty Input
def test_filter_on_empty_alert_list_returns_empty_list() -> None:
    for severity in SEVERITY_FILTERS:
        assert filter_alerts_by_severity([], severity) == []


def test_filter_does_not_change_service_alerts() -> None:
    service = MockIDSService()
    alerts_before = service.get_alerts()

    filter_alerts_by_severity(service.get_alerts(), "High")

    assert service.get_alerts() == alerts_before


# Acceptance Criteria - High Shows ALT-002, All Restores Three
def test_alerts_table_high_then_all_restores_every_alert() -> None:
    state = review_screen()
    state.refresh = lambda: AlertsFrame.refresh(state)
    AlertsFrame.refresh(state)

    state.severity_filter_var.set("High")
    AlertsFrame._on_severity_filter_changed(state, None)
    assert list(state.tree.rows) == ["ALT-002"]

    state.severity_filter_var.set("All")
    AlertsFrame._on_severity_filter_changed(state, None)
    assert list(state.tree.rows) == ["ALT-001", "ALT-002", "ALT-003"]


def test_changing_filter_clears_selection_of_hidden_alert() -> None:
    state = review_screen()
    state.refresh = lambda: AlertsFrame.refresh(state)
    AlertsFrame.refresh(state)
    state.tree.selected = ("ALT-001",)
    AlertsFrame._on_alert_selected(state, None)

    state.severity_filter_var.set("High")
    AlertsFrame._on_severity_filter_changed(state, None)

    assert state.tree.selection() == ()
    assert state.selected_alert_var.get() == "No alert selected"


# Regression - Save Still Works While Filtered
def test_review_saved_while_filtered_stays_in_history_after_reset() -> None:
    state = review_screen()
    state.refresh = lambda: AlertsFrame.refresh(state)
    state.severity_filter_var.set("High")
    AlertsFrame.refresh(state)
    state.tree.selected = ("ALT-002",)

    with patch("frontend.alerts.messagebox.showerror") as showerror:
        AlertsFrame._save_review(state)

    state.severity_filter_var.set("All")
    AlertsFrame._on_severity_filter_changed(state, None)

    showerror.assert_not_called()
    assert [review["alert_id"] for review in state.service.get_alert_reviews()] == ["ALT-002"]
    assert state.review_tree.rows["review-0"][:3] == ("ALT-002", "Needs investigation", "Open")
    assert len(state.tree.rows) == 3
