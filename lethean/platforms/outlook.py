"""Outlook / Microsoft 365 connector — plain IMAP against outlook.office365.com.

Covers @outlook.com, @hotmail.com and personal Microsoft 365 accounts. Use your
account password, or an app password (Microsoft account → Security → Advanced
sign-in options → App passwords; or the Authenticator app's "App passwords").
"""
from __future__ import annotations

from .email_base import EmailConnector


class OutlookConnector(EmailConnector):
    name = "outlook"
    display_name = "Outlook / Microsoft 365"
    imap_host = "outlook.office365.com"
    imap_port = 993
    default_folders = "INBOX"
    login_hint = (
        "Use your Outlook/Hotmail/Microsoft 365 address and password. If 'passwords alone "
        "aren't enough' is on, create an app password (Microsoft account → Security → Advanced "
        "sign-in options) and paste that instead. Optional: list more folders to scan."
    )