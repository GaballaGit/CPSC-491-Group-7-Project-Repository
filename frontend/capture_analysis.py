from __future__ import annotations

import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from .services.ids_service import IDSService
from .services.mock_ids_service import SAMPLE_CAPTURE_PATH


class CaptureAnalysisFrame(ttk.Frame):
    """Load a saved .pcap file and show what the signature rules flag."""

    _SCOPE_NOTE = (
        "Offline signature detection on a saved capture file: TCP port 23 (Telnet) "
        "and TCP port 21 (FTP) rules. No live capture, no AI/ML, no blocking."
    )
    # Set both colors: macOS dark mode draws white text, which is unreadable
    # on a light highlight if only the background is set.
    _FLAGGED_ROW_COLORS = {"background": "#f8d0cd", "foreground": "#5a0f0a"}
    _CAPTURE_FILE_TYPES = (
        ("Packet captures", "*.pcap *.pcapng *.cap"),
        ("All files", "*"),
    )

    def __init__(self, parent: tk.Misc, service: IDSService) -> None:
        super().__init__(parent, padding=16)
        self.service = service
        self.columnconfigure(0, weight=1)
        self.rowconfigure(3, weight=1)

        header = ttk.Frame(self)
        header.grid(row=0, column=0, sticky="ew", pady=(0, 6))
        header.columnconfigure(1, weight=1)
        ttk.Label(
            header, text="Capture Analysis", font=("TkDefaultFont", 18, "bold")
        ).grid(row=0, column=0, sticky="w")
        ttk.Button(
            header, text="Load capture file...", command=self._choose_capture_file
        ).grid(row=0, column=2, sticky="e", padx=(8, 0))
        ttk.Button(
            header, text="Load synthetic sample", command=self._load_sample
        ).grid(row=0, column=3, sticky="e", padx=(8, 0))

        ttk.Label(self, text=self._SCOPE_NOTE, wraplength=700, justify="left").grid(
            row=1, column=0, sticky="w", pady=(0, 8)
        )

        status = ttk.Frame(self)
        status.grid(row=2, column=0, sticky="ew", pady=(0, 8))
        self.source_var = tk.StringVar(value="Source: no capture loaded")
        self.summary_var = tk.StringVar(value="Load a capture file to run signature detection.")
        ttk.Label(status, textvariable=self.source_var).grid(row=0, column=0, sticky="w")
        ttk.Label(
            status, textvariable=self.summary_var, font=("TkDefaultFont", 12, "bold")
        ).grid(row=1, column=0, sticky="w")

        columns = (
            "number",
            "timestamp",
            "source_ip",
            "destination_ip",
            "protocol",
            "destination_port",
            "result",
            "threat_type",
            "alert_id",
        )
        self.tree = ttk.Treeview(self, columns=columns, show="headings", height=12)
        for column, heading, width in (
            ("number", "#", 40),
            ("timestamp", "Time (UTC)", 150),
            ("source_ip", "Source IP", 120),
            ("destination_ip", "Destination IP", 120),
            ("protocol", "Protocol", 70),
            ("destination_port", "Dest Port", 70),
            ("result", "Result", 90),
            ("threat_type", "Threat Type", 140),
            ("alert_id", "Alert ID", 80),
        ):
            self.tree.heading(column, text=heading)
            self.tree.column(column, width=width, anchor="w")
        self.tree.tag_configure("flagged", **self._FLAGGED_ROW_COLORS)
        self.tree.grid(row=3, column=0, sticky="nsew")

        ttk.Label(
            self,
            text="Flagged packets are added to the Alerts page and Dashboard counts.",
        ).grid(row=4, column=0, sticky="w", pady=(8, 0))

    def _choose_capture_file(self) -> None:
        path = filedialog.askopenfilename(
            parent=self,
            title="Open packet capture",
            initialdir=str(SAMPLE_CAPTURE_PATH.parent),
            filetypes=self._CAPTURE_FILE_TYPES,
        )
        if path:
            self.load_capture(path)

    def _load_sample(self) -> None:
        self.load_capture(SAMPLE_CAPTURE_PATH)

    def load_capture(self, path: str | Path) -> bool:
        try:
            result = self.service.load_capture_file(path)
        except ValueError as error:
            self.summary_var.set("Capture not loaded")
            messagebox.showerror("Capture not loaded", str(error), parent=self)
            return False

        self.source_var.set(f"Source: {result['source']}")
        self.summary_var.set(result["summary"])
        for item in self.tree.get_children():
            self.tree.delete(item)
        for row in result["packets"]:
            self.tree.insert(
                "",
                "end",
                iid=f"packet-{row['number']}",
                values=tuple(
                    row[key]
                    for key in (
                        "number",
                        "timestamp",
                        "source_ip",
                        "destination_ip",
                        "protocol",
                        "destination_port",
                        "result",
                        "threat_type",
                        "alert_id",
                    )
                ),
                tags=("flagged",) if row["result"] == "Flagged" else (),
            )
        return True
