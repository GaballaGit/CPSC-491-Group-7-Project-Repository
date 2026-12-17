from __future__ import annotations

import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from .services.ids_service import IDSService

SEVERITY_FILTERS = ("All", "High", "Medium", "Low")
ALERT_COLUMN_WIDTHS = {
    "timestamp": 155,
    "source_ip": 115,
    "threat_type": 145,
    "severity": 65,
    "confidence": 80,
}
# Row Colors - Background + Dark Mode Text
SEVERITY_ROW_COLORS = {
    "High": {"background": "#f8d7da", "foreground": "#58151c"},
    "Medium": {"background": "#fff3cd", "foreground": "#664d03"},
    "Low": {"background": "#d1e7dd", "foreground": "#0a3622"},
}
ALERT_DETAIL_FIELDS = (
    ("Alert ID", "alert_id"),
    ("Time", "timestamp"),
    ("Source IP", "source_ip"),
    ("Threat type", "threat_type"),
    ("Severity", "severity"),
    ("Detection method", "detection_method"),
    ("Confidence", "confidence"),
    ("Description", "description"),
)
_MISSING = "—"


# Severity Filter - All/High/Medium/Low
def filter_alerts_by_severity(alerts: list[dict], severity: str) -> list[dict]:
    if severity == "All":
        return list(alerts)
    return [alert for alert in alerts if alert.get("severity") == severity]


# Row Colors - Severity Tag
def severity_row_tags(severity: str) -> tuple[str, ...]:
    return (severity,) if severity in SEVERITY_ROW_COLORS else ()


# Confidence - Percent Text
def format_confidence(confidence: float | None) -> str:
    return "" if confidence is None else f"{float(confidence):.0%}"


# Details Panel - Label/Value Rows
def alert_detail_rows(alert: dict) -> list[tuple[str, str]]:
    rows = []
    for label, key in ALERT_DETAIL_FIELDS:
        value = alert.get(key)
        text = format_confidence(value) if key == "confidence" else value
        rows.append((label, str(text) if text not in (None, "") else _MISSING))
    return rows


# Details Panel - Fill Or Clear
def fill_alert_details(detail_vars: dict, alert: dict | None) -> None:
    if alert is None:
        rows = [(label, "") for label, _key in ALERT_DETAIL_FIELDS]
    else:
        rows = alert_detail_rows(alert)
    for label, text in rows:
        detail_vars[label].set(text)


class AlertsFrame(ttk.Frame):
    _ALERT_SOURCE_LABEL = "Source: Mock/Synthetic | Backend integration not verified"
    _REVIEW_DISPOSITIONS = (
        "Confirmed incident",
        "False positive",
        "Needs investigation",
    )

    def __init__(self, parent: tk.Misc, service: IDSService) -> None:
        super().__init__(parent, padding=16)
        self.service = service
        self.columnconfigure(0, weight=1)
        self.rowconfigure(1, weight=1)
        self.rowconfigure(3, weight=1)

        header = ttk.Frame(self)
        header.grid(row=0, column=0, columnspan=2, sticky="ew", pady=(0, 12))
        header.columnconfigure(1, weight=1)
        ttk.Label(header, text="Alerts", font=("TkDefaultFont", 18, "bold")).grid(
            row=0, column=0, sticky="w"
        )
        ttk.Label(header, text=self._ALERT_SOURCE_LABEL).grid(
            row=0, column=1, sticky="e"
        )

        # Severity Filter - Dropdown
        self.severity_filter_var = tk.StringVar(value="All")
        ttk.Label(header, text="Severity:").grid(row=0, column=2, sticky="e", padx=(16, 6))
        severity_box = ttk.Combobox(
            header,
            textvariable=self.severity_filter_var,
            values=SEVERITY_FILTERS,
            state="readonly",
            width=8,
        )
        severity_box.grid(row=0, column=3, sticky="e")
        severity_box.bind("<<ComboboxSelected>>", self._on_severity_filter_changed)

        columns = tuple(ALERT_COLUMN_WIDTHS)
        self.tree = ttk.Treeview(self, columns=columns, show="headings", height=12)
        for column, heading in (
            ("timestamp", "Timestamp"),
            ("source_ip", "Source IP"),
            ("threat_type", "Threat Type"),
            ("severity", "Severity"),
            ("confidence", "Confidence"),
        ):
            # Column Widths - Fit Default Window
            self.tree.heading(column, text=heading)
            self.tree.column(column, width=ALERT_COLUMN_WIDTHS[column], anchor="w")
        self.tree.grid(row=1, column=0, sticky="nsew")
        self.tree.bind("<<TreeviewSelect>>", self._on_alert_selected)

        # Row Colors - Severity Tags
        for severity, colors in SEVERITY_ROW_COLORS.items():
            self.tree.tag_configure(severity, **colors)

        # Details Panel - Selected Alert
        details_frame = ttk.LabelFrame(self, text="Alert details", padding=10)
        details_frame.grid(row=1, column=1, sticky="nsew", padx=(10, 0))
        details_frame.columnconfigure(1, weight=1)
        self.detail_vars = {label: tk.StringVar() for label, _key in ALERT_DETAIL_FIELDS}
        for row, (label, _key) in enumerate(ALERT_DETAIL_FIELDS):
            ttk.Label(details_frame, text=f"{label}:").grid(
                row=row, column=0, sticky="nw", padx=(0, 6), pady=2
            )
            ttk.Label(
                details_frame, textvariable=self.detail_vars[label], wraplength=220
            ).grid(row=row, column=1, sticky="nw", pady=2)

        review_frame = ttk.LabelFrame(self, text="Review selected alert", padding=10)
        review_frame.grid(row=2, column=0, columnspan=2, sticky="ew", pady=(10, 6))
        review_frame.columnconfigure(1, weight=1)
        review_frame.columnconfigure(3, weight=1)

        self.selected_alert_var = tk.StringVar(value="No alert selected")
        ttk.Label(review_frame, text="Selected alert:").grid(
            row=0, column=0, sticky="w", padx=(0, 6), pady=3
        )
        ttk.Label(review_frame, textvariable=self.selected_alert_var).grid(
            row=0, column=1, columnspan=3, sticky="w", pady=3
        )

        self.disposition_var = tk.StringVar()
        ttk.Label(review_frame, text="Disposition:").grid(
            row=1, column=0, sticky="w", padx=(0, 6), pady=3
        )
        self.disposition_box = ttk.Combobox(
            review_frame,
            textvariable=self.disposition_var,
            values=self._REVIEW_DISPOSITIONS,
            state="readonly",
        )
        self.disposition_box.grid(row=1, column=1, sticky="ew", padx=(0, 12), pady=3)

        self.reviewer_var = tk.StringVar()
        ttk.Label(review_frame, text="Reviewer:").grid(
            row=1, column=2, sticky="w", padx=(0, 6), pady=3
        )
        ttk.Entry(review_frame, textvariable=self.reviewer_var).grid(
            row=1, column=3, sticky="ew", pady=3
        )

        self.reason_var = tk.StringVar()
        ttk.Label(review_frame, text="Reason:").grid(
            row=2, column=0, sticky="w", padx=(0, 6), pady=3
        )
        ttk.Entry(review_frame, textvariable=self.reason_var).grid(
            row=2, column=1, columnspan=3, sticky="ew", pady=3
        )

        self.next_action_var = tk.StringVar()
        ttk.Label(review_frame, text="Next action:").grid(
            row=3, column=0, sticky="w", padx=(0, 6), pady=3
        )
        ttk.Entry(review_frame, textvariable=self.next_action_var).grid(
            row=3, column=1, sticky="ew", padx=(0, 12), pady=3
        )

        self.owner_var = tk.StringVar()
        ttk.Label(review_frame, text="Follow-up owner:").grid(
            row=3, column=2, sticky="w", padx=(0, 6), pady=3
        )
        ttk.Entry(review_frame, textvariable=self.owner_var).grid(
            row=3, column=3, sticky="ew", pady=3
        )

        self.review_status_var = tk.StringVar(value="Mock/Synthetic review data only")
        ttk.Button(review_frame, text="Save review", command=self._save_review).grid(
            row=4, column=2, sticky="e", padx=(0, 8), pady=(6, 0)
        )
        ttk.Button(
            review_frame, text="Export review history", command=self._export_review_history
        ).grid(row=4, column=3, sticky="e", pady=(6, 0))
        ttk.Label(review_frame, textvariable=self.review_status_var).grid(
            row=4, column=0, columnspan=2, sticky="w", pady=(6, 0)
        )

        history_frame = ttk.LabelFrame(self, text="Review history", padding=6)
        history_frame.grid(row=3, column=0, columnspan=2, sticky="nsew", pady=(4, 0))
        history_frame.columnconfigure(0, weight=1)
        history_frame.rowconfigure(0, weight=1)
        review_columns = ("alert_id", "disposition", "status", "reviewer", "reviewed_at")
        self.review_tree = ttk.Treeview(
            history_frame, columns=review_columns, show="headings", height=4
        )
        for column, heading, width in (
            ("alert_id", "Alert ID", 100),
            ("disposition", "Disposition", 150),
            ("status", "Review Status", 100),
            ("reviewer", "Reviewer", 120),
            ("reviewed_at", "Reviewed At (UTC)", 210),
        ):
            self.review_tree.heading(column, text=heading)
            self.review_tree.column(column, width=width, anchor="w")
        self.review_tree.grid(row=0, column=0, sticky="nsew")

        self.refresh()

    def refresh(self) -> None:
        for item in self.tree.get_children():
            self.tree.delete(item)
        alerts = filter_alerts_by_severity(
            self.service.get_alerts(), self.severity_filter_var.get()
        )
        for alert in alerts:
            self.tree.insert(
                "",
                "end",
                iid=str(alert.get("alert_id", "")),
                values=(
                    alert.get("timestamp", ""),
                    alert.get("source_ip", ""),
                    alert.get("threat_type", ""),
                    alert.get("severity", ""),
                    format_confidence(alert.get("confidence")),
                ),
                tags=severity_row_tags(alert.get("severity", "")),
            )
        self.selected_alert_var.set("No alert selected")
        fill_alert_details(self.detail_vars, None)
        self._refresh_review_history()

    def _on_severity_filter_changed(self, _event: tk.Event[tk.Misc]) -> None:
        self.refresh()

    def _on_alert_selected(self, _event: tk.Event[tk.Misc]) -> None:
        selected = self.tree.selection()
        self.selected_alert_var.set(selected[0] if selected else "No alert selected")
        alert = None
        if selected:
            alert = next(
                (a for a in self.service.get_alerts() if str(a.get("alert_id")) == selected[0]),
                None,
            )
        fill_alert_details(self.detail_vars, alert)

    def _refresh_review_history(self) -> None:
        for item in self.review_tree.get_children():
            self.review_tree.delete(item)
        for index, review in enumerate(self.service.get_alert_reviews()):
            self.review_tree.insert(
                "",
                "end",
                iid=f"review-{index}",
                values=(
                    review.get("alert_id", ""),
                    review.get("disposition", ""),
                    review.get("status", ""),
                    review.get("reviewer", ""),
                    review.get("reviewed_at", ""),
                ),
            )

    def _save_review(self) -> None:
        selected = self.tree.selection()
        if not selected:
            self.review_status_var.set("Review not saved")
            messagebox.showerror(
                "Review not saved", "Select an alert before saving a review.", parent=self
            )
            return

        try:
            self.service.review_alert(
                alert_id=selected[0],
                disposition=self.disposition_var.get(),
                reason=self.reason_var.get(),
                reviewer=self.reviewer_var.get(),
                next_action=self.next_action_var.get(),
                owner=self.owner_var.get(),
            )
        except ValueError as error:
            self.review_status_var.set("Review not saved")
            messagebox.showerror("Review not saved", str(error), parent=self)
            return

        self._refresh_review_history()
        self.review_status_var.set("Mock/Synthetic review saved in memory only")
        self.disposition_var.set("")
        self.reason_var.set("")
        self.next_action_var.set("")
        self.owner_var.set("")

    def _export_review_history(self) -> None:
        reviews = self.service.get_alert_reviews()
        if not reviews:
            self.review_status_var.set("There are no review records to export")
            return

        destination = filedialog.asksaveasfilename(
            parent=self,
            title="Export mock alert review history",
            defaultextension=".json",
            filetypes=(("JSON files", "*.json"),),
            initialfile="mock_alert_review_history.json",
        )
        if not destination:
            self.review_status_var.set("Review history export cancelled")
            return

        try:
            export_path = self.service.export_alert_reviews(destination)
        except OSError as error:
            self.review_status_var.set("Review history export failed")
            messagebox.showerror("Export failed", str(error), parent=self)
            return

        self.review_status_var.set(f"Mock/Synthetic review evidence exported: {export_path}")
