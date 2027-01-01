"""Gmail connector — plain IMAP against imap.gmail.com.

No API key, no OAuth dance: your Gmail address + password (or an *app
password* if 2-step verification is on: Google Account → Security → App
Passwords). Deletion flags the message and expunges it, so it's gone from
the mailbox immediately — not just moved to Trash.
"""
from __future__ import annotations

from .email_base import EmailConnector


class GmailConnector(EmailConnector):
    name = "gmail"
    display_name = "Gmail"
    imap_host = "imap.gmail.com"
    imap_port = 993
    default_folders = "INBOX"
    login_hint = (
        "Use your Gmail address and password. If 2-step verification is on, create an "
        "app password first (Google Account → Security → App passwords) and paste that instead. "
        "Optional: list more folders to scan (e.g. INBOX,Sent)."
    )