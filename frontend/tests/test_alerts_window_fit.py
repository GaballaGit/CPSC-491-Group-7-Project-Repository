"""Headless layout checks: the Alerts screen fits the default window (SCRUM-100)."""

from __future__ import annotations

from frontend.alerts import ALERT_COLUMN_WIDTHS
from frontend.app import DEFAULT_WINDOW_SIZE, MIN_WINDOW_SIZE

# Layout Budget - Measured With ALT-002 Selected
SIDEBAR_AND_PADDING = (161, 16)
DETAILS_PANEL_WIDTH = 328
SCREEN_OVERHEAD_WIDTH = 42
TABLE_BORDER = 2
ALERTS_SCREEN_HEIGHT = 625
SMALL_LAPTOP_SCREEN = (1366, 768)


def required_window_width() -> int:
    table = sum(ALERT_COLUMN_WIDTHS.values()) + TABLE_BORDER
    return SIDEBAR_AND_PADDING[0] + table + DETAILS_PANEL_WIDTH + SCREEN_OVERHEAD_WIDTH


def test_column_widths_cover_every_table_column() -> None:
    assert tuple(ALERT_COLUMN_WIDTHS) == (
        "timestamp",
        "source_ip",
        "threat_type",
        "severity",
        "confidence",
    )


# Boundary Value Analysis - New Default Window Fits
def test_alerts_screen_fits_default_window_width() -> None:
    assert required_window_width() <= DEFAULT_WINDOW_SIZE[0]


def test_alerts_screen_fits_default_window_height() -> None:
    assert ALERTS_SCREEN_HEIGHT + SIDEBAR_AND_PADDING[1] <= DEFAULT_WINDOW_SIZE[1]


# Boundary Value Analysis - Old 1000 px Window Was Too Narrow
def test_old_default_window_width_was_too_narrow() -> None:
    assert required_window_width() > 1000


# Boundary Value Analysis - Demo Laptop Screen
def test_default_window_fits_a_1366x768_laptop_screen() -> None:
    assert DEFAULT_WINDOW_SIZE[0] <= SMALL_LAPTOP_SCREEN[0]
    assert DEFAULT_WINDOW_SIZE[1] <= SMALL_LAPTOP_SCREEN[1]


def test_minimum_window_size_is_unchanged() -> None:
    assert MIN_WINDOW_SIZE == (800, 500)
