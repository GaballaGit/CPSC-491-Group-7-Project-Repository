from __future__ import annotations

import ipaddress
import json
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from capture.capture_file_analyzer import (
    CaptureAnalysis,
    CaptureFileError,
    PacketAnalysis,
    analyze_capture_file,
)

from .ids_service import IDSService

DATA_DIR = Path(__file__).resolve().parent.parent / "data"
SAMPLE_CAPTURE_PATH = DATA_DIR / "sample_capture.pcap"

_THREAT_LABELS = {
    "suspicious_telnet": "Suspicious Telnet",
    "suspicious_ftp": "Suspicious FTP",
}


def threat_label(threat_type: str) -> str:
    """Display name for a detector threat type, e.g. suspicious_ftp -> Suspicious FTP."""
    return _THREAT_LABELS.get(threat_type, threat_type.replace("_", " ").title())


class MockIDSService(IDSService):
    """Mock IDS service used for frontend development before backend integration."""

    _REQUIRED_ALERT_FIELDS = frozenset(
        {
            "alert_id",
            "timestamp",
            "source_ip",
            "threat_type",
            "severity",
            "detection_method",
            "confidence",
            "description",
        }
    )
    _SUPPORTED_SEVERITIES = frozenset({"Normal", "Low", "Medium", "High"})
    _REVIEW_DISPOSITIONS = frozenset(
        {"Confirmed incident", "False positive", "Needs investigation"}
    )

    def __init__(self, data_path: str | Path | None = None) -> None:
        if data_path is None:
            data_path = DATA_DIR / "sample_alerts.json"
        self._data_path = Path(data_path)
        self._alerts = self._load_alerts()
        # Alerts from the most recently loaded capture file. IDs keep counting
        # across loads so review history never points at a reused ID.
        self._capture_alerts: list[dict[str, Any]] = []
        self._capture_alert_counter = 0
        self._alert_reviews: list[dict[str, Any]] = []
        self._banned_ips: list[dict[str, Any]] = [
            {
                "ip_address": "198.51.100.42",
                "blocked_at": "2026-09-17T18:40:00",
                "reason": "Repeated suspicious connection attempts",
                "severity": "High",
            }
        ]
        self._settings: dict[str, Any] = {
            "alerts_enabled": True,
            "logging_enabled": True,
            "network_interface": "Mock Interface",
        }

    def _load_alerts(self) -> list[dict[str, Any]]:
        with self._data_path.open("r", encoding="utf-8") as file:
            data = json.load(file)
        if not isinstance(data, list):
            raise ValueError("sample_alerts.json must contain a JSON array")

        for index, alert in enumerate(data):
            self._validate_alert(alert, index)
        return data

    @classmethod
    def _validate_alert(cls, alert: object, index: int) -> None:
        if not isinstance(alert, dict):
            raise ValueError(f"alert at index {index} must be a JSON object")

        missing_fields = cls._REQUIRED_ALERT_FIELDS.difference(alert)
        if missing_fields:
            missing = ", ".join(sorted(missing_fields))
            raise ValueError(f"alert at index {index} is missing required fields: {missing}")

        severity = alert["severity"]
        if severity not in cls._SUPPORTED_SEVERITIES:
            raise ValueError(f"alert at index {index} has unsupported severity: {severity}")

        confidence = alert["confidence"]
        if (
            isinstance(confidence, bool)
            or not isinstance(confidence, (int, float))
            or not 0 <= confidence <= 1
        ):
            raise ValueError(
                f"alert at index {index} confidence must be a number between 0 and 1"
            )

    def get_dashboard_summary(self) -> dict[str, Any]:
        severity_counts = {"Normal": 0, "Low": 0, "Medium": 0, "High": 0}
        alerts = self._all_alerts()
        for alert in alerts:
            severity = str(alert.get("severity", "Normal"))
            severity_counts[severity] = severity_counts.get(severity, 0) + 1

        return {
            "device_count": 6,
            "active_alert_count": len(alerts),
            "banned_ip_count": len(self._banned_ips),
            "severity_counts": severity_counts,
        }

    def _all_alerts(self) -> list[dict[str, Any]]:
        return self._alerts + self._capture_alerts

    def get_alerts(self) -> list[dict[str, Any]]:
        return deepcopy(self._all_alerts())

    def load_capture_file(self, path: str | Path) -> dict[str, Any]:
        """Run the signature rules over a capture file; flagged packets become alerts.

        Loading another file replaces the alerts from the previous capture.
        The bundled mock alerts are never changed.
        """
        try:
            analysis = analyze_capture_file(path)
        except CaptureFileError as error:
            raise ValueError(str(error)) from error

        source = self._capture_source_label(analysis.path)
        alerts = [
            self._capture_packet_to_alert(packet, source)
            for packet in analysis.flagged
        ]
        self._capture_alerts = alerts
        return {
            "file_name": analysis.path.name,
            "source": source,
            "summary": analysis.summary_text(),
            "packets_read": analysis.packets_read,
            "flagged_count": len(analysis.flagged),
            "clean_count": analysis.clean_count,
            "skipped_count": analysis.skipped_count,
            "truncated": analysis.truncated,
            "alert_ids": [alert["alert_id"] for alert in alerts],
            "packets": self._capture_packet_rows(analysis, alerts),
        }

    @staticmethod
    def _capture_source_label(path: Path) -> str:
        try:
            is_sample = path.resolve() == SAMPLE_CAPTURE_PATH.resolve()
        except OSError:
            is_sample = False
        if is_sample:
            return "Capture file (synthetic sample)"
        return f"Capture file: {path.name}"

    def _capture_packet_to_alert(
        self, packet: PacketAnalysis, source: str
    ) -> dict[str, Any]:
        event, result = packet.event, packet.result
        self._capture_alert_counter += 1
        port = event.destination_port
        source_port = f":{event.source_port}" if event.source_port is not None else ""
        return {
            "alert_id": f"CAP-{self._capture_alert_counter:03d}",
            "timestamp": event.timestamp.strftime("%Y-%m-%dT%H:%M:%S"),
            "source_ip": event.src_ip,
            "destination_ip": event.dest_ip,
            "threat_type": threat_label(result.threat_type),
            "severity": result.severity.capitalize(),
            "detection_method": "Signature rule",
            "confidence": None,
            "description": (
                f"Packet {packet.number}: {event.protocol} from {event.src_ip}{source_port} "
                f"to {event.dest_ip}:{port} matched the {result.threat_type} signature rule. "
                f"Timestamp is UTC. Source: {source}."
            ),
            "data_source": source,
        }

    @staticmethod
    def _capture_packet_rows(
        analysis: CaptureAnalysis, alerts: list[dict[str, Any]]
    ) -> list[dict[str, Any]]:
        alert_ids = iter(alert["alert_id"] for alert in alerts)
        rows = []
        for packet in analysis.packets:
            event = packet.event
            if packet.skipped:
                result, threat, alert_id = "Not analyzed", "Unsupported protocol", ""
            elif packet.flagged:
                result = "Flagged"
                threat = threat_label(packet.result.threat_type)
                alert_id = next(alert_ids)
            else:
                result, threat, alert_id = "Clean", "", ""
            rows.append(
                {
                    "number": packet.number,
                    "timestamp": (
                        event.timestamp.strftime("%Y-%m-%dT%H:%M:%S") if event else ""
                    ),
                    "source_ip": event.src_ip if event else "",
                    "destination_ip": event.dest_ip if event else "",
                    "protocol": event.protocol if event else "",
                    "destination_port": (
                        "" if event is None or event.destination_port is None
                        else event.destination_port
                    ),
                    "result": result,
                    "threat_type": threat,
                    "alert_id": alert_id,
                }
            )
        return rows

    def get_alert_reviews(self) -> list[dict[str, Any]]:
        return deepcopy(self._alert_reviews)

    def export_alert_reviews(self, destination: str | Path) -> Path:
        """Export current mock review records as a clearly labeled evidence file."""
        export_path = Path(destination)
        payload = {
            "data_source": "Mock/Synthetic",
            "exported_at": datetime.now(timezone.utc).isoformat(),
            "persistence_note": "Exported review records are not tamper-resistant audit logs.",
            "reviews": self.get_alert_reviews(),
        }
        export_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        return export_path

    def review_alert(
        self,
        alert_id: str,
        disposition: str,
        reason: str,
        reviewer: str,
        next_action: str = "",
        owner: str = "",
    ) -> dict[str, Any]:
        alert = next(
            (item for item in self._all_alerts() if item["alert_id"] == alert_id), None
        )
        if alert is None:
            raise ValueError(f"unknown alert ID: {alert_id}")
        if disposition not in self._REVIEW_DISPOSITIONS:
            raise ValueError(f"unsupported alert disposition: {disposition}")
        if not reason.strip():
            raise ValueError("review reason is required")
        if not reviewer.strip():
            raise ValueError("reviewer is required")

        requires_follow_up = disposition in {
            "Confirmed incident",
            "Needs investigation",
        }
        if requires_follow_up and not next_action.strip():
            raise ValueError("next action is required for this disposition")
        if requires_follow_up and not owner.strip():
            raise ValueError("follow-up owner is required for this disposition")

        review = {
            "alert_id": alert_id,
            "disposition": disposition,
            "reason": reason.strip(),
            "reviewer": reviewer.strip(),
            "reviewed_at": datetime.now(timezone.utc).isoformat(),
            "next_action": next_action.strip(),
            "owner": owner.strip(),
            "status": "Closed" if disposition == "False positive" else "Open",
            "data_source": alert.get("data_source", "Mock/Synthetic"),
        }
        self._alert_reviews.append(review)
        return deepcopy(review)

    def get_logs(self) -> list[dict[str, Any]]:
        return [
            {
                "timestamp": alert["timestamp"],
                "event_type": "Security Alert",
                "ip_address": alert["source_ip"],
                "description": alert["description"],
                "severity": alert["severity"],
                "action_taken": "Pending review",
            }
            for alert in self._all_alerts()
        ]

    def get_banned_ips(self) -> list[dict[str, Any]]:
        return deepcopy(self._banned_ips)

    @staticmethod
    def _normalize_ip(ip_address: str) -> str:
        value = ip_address.strip()

        if not value:
            raise ValueError("IP address is required.")

        try:
            return str(ipaddress.ip_address(value))
        except ValueError as exc:
            raise ValueError("Enter a valid IPv4 or IPv6 address.") from exc

    def validate_ip(self, ip_address: str) -> dict[str, Any]:
        try:
            normalized_ip = self._normalize_ip(ip_address)
        except ValueError as exc:
            return {
                "success": False,
                "message": str(exc),
            }

        return {
            "success": True,
            "message": "Valid IP address.",
            "ip_address": normalized_ip,
        }
    def block_ip(self, ip_address: str) -> dict[str, Any]:
        try:
            normalized_ip = self._normalize_ip(ip_address)
        except ValueError as exc:
            return {"success": False, "message": str(exc)}

        for item in self._banned_ips:
            try:
                existing_ip = self._normalize_ip(item["ip_address"])
            except ValueError:
                existing_ip = item["ip_address"].strip()

            if existing_ip == normalized_ip:
                return {
                    "success": False,
                    "message": f"{normalized_ip} is already on the mock ban list.",
                }

        self._banned_ips.append(
            {
                "ip_address": normalized_ip,
                "blocked_at": "mock-now",
                "reason": "Mock user action",
                "severity": "Manual",
            }
        )

        return {
            "success": True,
            "message": f"Mock block request succeeded for {normalized_ip}.",
        }

    def unblock_ip(self, ip_address: str) -> dict[str, Any]:
        try:
            normalized_ip = self._normalize_ip(ip_address)
        except ValueError as exc:
            return {"success": False, "message": str(exc)}

        for index, item in enumerate(self._banned_ips):
            try:
                existing_ip = self._normalize_ip(item["ip_address"])
            except ValueError:
                existing_ip = item["ip_address"].strip()

            if existing_ip == normalized_ip:
                del self._banned_ips[index]
                return {
                    "success": True,
                    "message": f"Mock unblock request succeeded for {normalized_ip}.",
                }

        return {
            "success": False,
            "message": f"{normalized_ip} is not on the mock ban list.",
        }
    def get_settings(self) -> dict[str, Any]:
        return deepcopy(self._settings)
