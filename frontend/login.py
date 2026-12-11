"""Login view; network work runs off the Tk thread, results are polled on it."""
from __future__ import annotations

from queue import Empty, Queue
from threading import Thread
import tkinter as tk
from tkinter import ttk

from .services.auth_service import AuthError


class LoginFrame(ttk.Frame):
    def __init__(self, parent, auth, on_success, allow_offline=False):
        super().__init__(parent, padding=40)
        self.auth = auth
        self.on_success = on_success
        self.results = Queue()
        self.pending = False
        self.registering = False
        self.poll_id = None
        self.heading = ttk.Label(self, text="Sign in to AI-IDS", font=("TkDefaultFont", 20, "bold"))
        self.heading.pack(pady=12)
        ttk.Label(self, text="Username").pack()
        self.username = ttk.Entry(self, width=32)
        self.username.pack(pady=6)
        ttk.Label(self, text="Password").pack()
        self.password = ttk.Entry(self, width=32, show="*")
        self.password.pack(pady=6)
        self.registration_fields = ttk.Frame(self)
        ttk.Label(self.registration_fields, text="Confirm password").pack()
        self.confirm_password = ttk.Entry(self.registration_fields, width=32, show="*")
        self.confirm_password.pack(pady=6)
        ttk.Label(
            self.registration_fields, wraplength=500,
            text="Password: at least 8 characters, uppercase, lowercase, a number and a special character.",
        ).pack(pady=6)
        self.submit = ttk.Button(self, text="Sign in", command=self.sign_in)
        self.submit.pack(pady=12)
        self.message = ttk.Label(self, text="", wraplength=500)
        self.message.pack(pady=8)
        self.mode_button = ttk.Button(self, text="Create account", command=self.toggle_mode)
        self.mode_button.pack(pady=6)
        self.confirm_password.bind("<Return>", lambda event: self.sign_in())
        self.offline_button = None
        if allow_offline:
            self.offline_button = ttk.Button(
                self, text="Offline demo (mock data, no authentication)", command=self.offline
            )
            self.offline_button.pack(pady=12)
        self.password.bind("<Return>", lambda event: self.sign_in())
        self.username.focus_set()

    def toggle_mode(self):
        if self.pending:
            return
        self.registering = not self.registering
        self.password.delete(0, tk.END)
        self.confirm_password.delete(0, tk.END)
        self.message.configure(text="")
        self.heading.configure(text="Create an AI-IDS account" if self.registering else "Sign in to AI-IDS")
        self.submit.configure(text="Create account" if self.registering else "Sign in")
        self.mode_button.configure(text="Back to sign in" if self.registering else "Create account")
        if self.registering:
            self.registration_fields.pack(before=self.submit, pady=6)
        else:
            self.registration_fields.pack_forget()
        self.password.focus_set()

    def sign_in(self):
        if self.pending:
            return
        username, password = self.username.get(), self.password.get()
        confirmation = self.confirm_password.get() if self.registering else None
        self.password.delete(0, tk.END)
        self.confirm_password.delete(0, tk.END)
        if not username.strip() or not password:
            self.message.configure(text="Enter your username and password.")
            return
        if self.registering and password != confirmation:
            self.message.configure(text="Passwords do not match. Please re-enter both passwords.")
            return
        self.pending = True
        self.submit.state(["disabled"])
        self.mode_button.state(["disabled"])
        self.username.state(["disabled"])
        self.password.state(["disabled"])
        self.confirm_password.state(["disabled"])
        if self.offline_button:
            self.offline_button.state(["disabled"])
        self.message.configure(text="Creating account…" if self.registering else "Signing in…")
        Thread(target=self._login, args=(username, password), daemon=True).start()
        self.poll_id = self.after(50, self._poll)

    def _login(self, username, password):
        try:
            if self.registering:
                self.auth.register(username, password)
            else:
                self.auth.login(username, password)
            self.results.put(None)
        except AuthError as error:
            self.results.put(str(error))

    def _poll(self):
        self.poll_id = None
        try:
            error = self.results.get_nowait()
        except Empty:
            self.poll_id = self.after(50, self._poll)
            return
        self.pending = False
        if error is None and not self.registering:
            self.on_success()
            return
        self.submit.state(["!disabled"])
        self.mode_button.state(["!disabled"])
        self.username.state(["!disabled"])
        self.password.state(["!disabled"])
        self.confirm_password.state(["!disabled"])
        if self.offline_button:
            self.offline_button.state(["!disabled"])
        if error is None:
            self.toggle_mode()
            self.message.configure(text="Account created! Sign in with your new account.")
        else:
            self.message.configure(text=error)
        self.password.focus_set()

    def offline(self):
        if not self.pending:
            self.password.delete(0, tk.END)
            self.confirm_password.delete(0, tk.END)
            self.auth.enter_offline()
            self.on_success()

    def destroy(self):
        if self.poll_id is not None:
            self.after_cancel(self.poll_id)
        super().destroy()
