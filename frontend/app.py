from __future__ import annotations

import os
import tkinter as tk
from tkinter import ttk

from .alerts import AlertsFrame
from .ban_list import BanListFrame
from .capture_analysis import CaptureAnalysisFrame
from .dashboard import DashboardFrame
from .log_history import LogHistoryFrame
from .login import LoginFrame
from .services.auth_service import AuthService
from .services.mock_ids_service import MockIDSService
from .settings import SettingsFrame

DEFAULT_WINDOW_SIZE = (1120, 700)
MIN_WINDOW_SIZE = (800, 500)


class AIIDSApp(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title("AI-IDS")
        # Window Size - Fits Alerts Screen
        self.geometry("{}x{}".format(*DEFAULT_WINDOW_SIZE))
        self.minsize(*MIN_WINDOW_SIZE)

        self.auth = AuthService()
        self.container = None
        self.frames = {}
        self.show_login()

    def _clear_view(self):
        if self.container is not None:
            self.container.destroy()
        self.frames = {}

    def show_login(self):
        self.auth.logout()
        self._clear_view()
        self.container = LoginFrame(
            self, self.auth, self.show_dashboard,
            allow_offline=os.environ.get("AIIDS_ALLOW_OFFLINE_DEMO") == "1",
        )
        self.container.pack(fill="both", expand=True)

    def show_dashboard(self):
        if not self.auth.has_access:
            return
        self._clear_view()
        self.service = MockIDSService()
        container = self.container = ttk.Frame(self, padding=8)
        container.pack(fill="both", expand=True)
        container.columnconfigure(1, weight=1)
        container.rowconfigure(0, weight=1)

        navigation = ttk.Frame(container, padding=(4, 8))
        navigation.grid(row=0, column=0, sticky="ns")

        self.content = ttk.Frame(container)
        self.content.grid(row=0, column=1, sticky="nsew")
        self.content.columnconfigure(0, weight=1)
        self.content.rowconfigure(0, weight=1)

        dashboard = DashboardFrame(self.content, self.service)

        self.frames = {
            "Dashboard": dashboard,
            "Alerts": AlertsFrame(self.content, self.service),
            "Capture Analysis": CaptureAnalysisFrame(self.content, self.service),
            "Log History": LogHistoryFrame(self.content, self.service),
            "Ban List": BanListFrame(
                self.content,
                self.service,
                on_change=dashboard.refresh,
            ),
            "Settings": SettingsFrame(self.content, self.service),
        }

        for frame in self.frames.values():
            frame.grid(row=0, column=0, sticky="nsew")

        ttk.Label(navigation, text="AI-IDS", font=("TkDefaultFont", 16, "bold")).pack(
            anchor="w", pady=(0, 12)
        )
        identity = (
            "OFFLINE DEMO\nNot authenticated"
            if self.auth.offline else f"Signed in as: {self.auth.username}"
        )
        ttk.Label(navigation, text=identity, wraplength=180).pack(anchor="w", pady=8)
        ttk.Label(navigation, text="Mock/Synthetic IDS data", wraplength=180).pack(anchor="w", pady=8)
        ttk.Button(navigation, text="Log out", command=self.show_login).pack(fill="x", pady=8)
        for name in self.frames:
            ttk.Button(
                navigation,
                text=name,
                width=18,
                command=lambda page=name: self.show_frame(page),
            ).pack(fill="x", pady=3)

        self.show_frame("Dashboard")

    def show_frame(self, name: str) -> None:
        if not self.auth.has_access:
            return
        frame = self.frames[name]
        refresh = getattr(frame, "refresh", None)
        if callable(refresh):
            refresh()
        frame.tkraise()


def run() -> None:
    app = AIIDSApp()
    app.mainloop()
