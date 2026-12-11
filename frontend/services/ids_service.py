from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any


class IDSService(ABC):
    """Frontend-facing contract for IDS data and response actions.

    This interface intentionally contains no monitoring, detection, ML, or firewall
    implementation. It only defines what the frontend expects from a service layer.
    """

    @abstractmethod
    def get_dashboard_summary(self) -> dict[str, Any]:
        """Return high-level values for the dashboard."""

    @abstractmethod
    def get_alerts(self) -> list[dict[str, Any]]:
        """Return alert records for presentation."""

    @abstractmethod
    def load_capture_file(self, path: str | Path) -> dict[str, Any]:
        """Run signature detection over a saved capture file.

        Flagged packets become alerts. Returns a summary and per-packet rows.
        Raises ValueError when the file cannot be read as a capture.
        """

    @abstractmethod
    def get_alert_reviews(self) -> list[dict[str, Any]]:
        """Return mock or backend-provided alert review records."""

    @abstractmethod
    def review_alert(
        self,
        alert_id: str,
        disposition: str,
        reason: str,
        reviewer: str,
        next_action: str = "",
        owner: str = "",
    ) -> dict[str, Any]:
        """Record an alert disposition and its required follow-up details."""

    @abstractmethod
    def export_alert_reviews(self, destination: str | Path) -> Path:
        """Export review evidence to a user-selected destination."""

    @abstractmethod
    def get_logs(self) -> list[dict[str, Any]]:
        """Return log records for presentation."""

    @abstractmethod
    def get_banned_ips(self) -> list[dict[str, Any]]:
        """Return currently blocked IP records."""
    @abstractmethod
    def validate_ip(self, ip_address: str) -> dict[str, Any]:
        """Validate and normalize an IPv4 or IPv6 address."""

    @abstractmethod
    def block_ip(self, ip_address: str) -> dict[str, Any]:
        """Request that an IP be blocked and return a result payload."""

    @abstractmethod
    def unblock_ip(self, ip_address: str) -> dict[str, Any]:
        """Request that an IP be unblocked and return a result payload."""

    @abstractmethod
    def get_settings(self) -> dict[str, Any]:
        """Return frontend-visible settings."""
