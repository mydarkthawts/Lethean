"""Shared IMAP connector logic for mailbox providers (Gmail, Outlook, ...).

The approach: log in with *your* mailbox credentials and talk straight to the
mail server — no middle server. We use
plain IMAP (stdlib `imaplib`), so the only "token" you ever need is your own
password or an app password.

Scanning walks each configured folder newest-first (UID batches from the end
of the mailbox backwards), which lets the filter engine stop early once it
reaches the `since` date — same trick as every other connector here.
"""
from __future__ import annotations

import email as emaillib
import imaplib
import re
import time
from datetime import datetime, timedelta, timezone

from ..filters import Filter
from .base import Connector, Item

from ..browser import user_agent  # shared browser identity for outbound requests
UA = user_agent()


def _imap_date(s: str | None) -> str:
    """'2024-01-31' → '31-Jan-2024' (IMAP SEARCH date format)."""
    from datetime import datetime as _dt
    d = _dt.strptime(s.strip(), "%Y-%m-%d")
    return f"{d.strftime('%d-%b-%Y')}"


def _or_expr(terms: list[str]) -> str:
    """IMAP SEARCH OR takes exactly two operands; nest to get N-way OR.

    ['a','b','c'] → '(OR a (OR b c))'
    """
    expr = terms[-1]
    for t in reversed(terms[:-1]):
        expr = f"(OR {t} {expr})"
    return expr


class EmailConnector(Connector):
    """Base class: IMAP read + flag-delete. Subclasses set hosts/hints."""

    name = "email"
    display_name = "Email"
    imap_host = ""
    imap_port = 993
    kinds = ["email"]
    delete_delay = 0.15
    # Folders the user may list in config (kept loose: any folder name works)
    default_folders = "INBOX"

    auth_fields = [
        ("email", "Email address"),
        ("password", "Password / app password"),
        ("folders", f"Folders to scan (comma-separated, default: {default_folders})"),
    ]

    # -- config helpers ------------------------------------------------------
    def _email(self) -> str:
        return self.config().get("email", "")

    def _folders(self) -> list[str]:
        raw = (self.config().get("folders") or self.default_folders).strip()
        return [f.strip() for f in raw.split(",") if f.strip()] or ["INBOX"]

    # -- IMAP -----------------------------------------------------------------
    def _connect(self) -> imaplib.IMAP4_SSL:
        cfg = self.config()
        if not cfg.get("email") or not cfg.get("password"):
            raise RuntimeError("Email + password not set")
        conn = imaplib.IMAP4_SSL(self.imap_host, self.imap_port)
        conn.login(cfg["email"], cfg["password"])
        return conn

    def status(self) -> dict:
        cfg = self.config()
        if not cfg.get("email") or not cfg.get("password"):
            return {"authenticated": False, "who": "", "detail": "No credentials set"}
        try:
            conn = self._connect()
            conn.logout()
            return {"authenticated": True, "who": cfg["email"],
                    "detail": f"IMAP {self.imap_host}:{self.imap_port}"}
        except Exception as e:  # noqa: BLE001
            return {"authenticated": False, "who": cfg.get("email", ""), "detail": str(e)[:200]}

    # -- header parsing --------------------------------------------------------
    @staticmethod
    def _parse_headers(raw: bytes) -> dict:
        """Parse a FETCH BODY.PEEK[HEADER] payload into {from, subject, date, message_id}."""
        msg = emaillib.message_from_bytes(raw)
        raw_date = msg.get("Date", "")
        dt = None
        if raw_date:
            try:
                dt = emaillib.utils.parsedate_to_datetime(raw_date)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                dt = dt.astimezone(timezone.utc)
            except Exception:  # noqa: BLE001
                dt = None
        return {
            "from": (msg.get("From") or "").strip(),
            "subject": (msg.get("Subject") or "").strip(),
            "date": dt,
            "message_id": (msg.get("Message-ID") or "").strip().strip("<>"),
        }

    # -- enumeration -------------------------------------------------------------
    def list_items(self, f: Filter, progress=None):
        emitted = 0
        with self._connect() as conn:
            for folder in self._folders():
                typ, data = conn.select(f'"{folder}"', readonly=True)
                if typ != "OK":
                    continue
                total = int(data[0]) if data and data[0].isdigit() else 0
                if not total:
                    continue

                # Server-side narrowing: date window + keywords (subject/sender/body).
                # Filter semantics are OR-across-keywords, so build one nested
                # parenthesized OR over every keyword × field combination.
                search: list[str] = []
                s, u = f.since_dt(), f.until_dt()
                if s:
                    search.append(f"SINCE {_imap_date(s.strftime('%Y-%m-%d'))}")
                if u:
                    # IMAP BEFORE is exclusive and day-granular: a bare until date
                    # means "through end of that day", so bound it the NEXT day.
                    search.append(f"BEFORE {_imap_date((u + timedelta(days=1)).strftime('%Y-%m-%d'))}")
                kw_terms = [
                    f'{field} "{kw}"'
                    for kw in f.keywords
                    for field in ("SUBJECT", "BODY", "FROM")
                ]
                if kw_terms:
                    search.append(_or_expr(kw_terms))

                if search:
                    typ, resp = conn.uid("SEARCH", None, *search)
                else:
                    typ, resp = conn.uid("SEARCH", None, "ALL")
                if typ != "OK" or not resp or not resp[0]:
                    continue
                uids = list(reversed(resp[0].split()))  # newest first (UIDs ascend with time)
                stop_folder = False  # can_stop ends THIS folder; later folders may hold newer mail

                BATCH = 100
                for i in range(len(uids), 0, -BATCH):
                    chunk = uids[i - BATCH: i]
                    rng = f"{chunk[-1]}:{chunk[0]}"
                    typ, fetched = conn.uid("FETCH", rng, "(UID BODY.PEEK[HEADER.FIELDS (DATE FROM SUBJECT MESSAGE-ID)])")
                    if typ != "OK":
                        continue
                    for block in self._split_fetch(fetched):
                        uid_s, header_bytes = block
                        hdrs = self._parse_headers(header_bytes)
                        dt = hdrs["date"] or datetime.now(timezone.utc)
                        # B10: folder is part of the identity — the same Message-ID can
                        # sit in two folders (the upsert collision lost a row), and a
                        # moved message gets a fresh id instead of a stale extra.folder.
                        item_id = f"{folder}:{hdrs['message_id'] or uid_s}"
                        text = f"From: {hdrs['from']}\nSubject: {hdrs['subject']}"
                        item = Item(
                            id=item_id,
                            platform=self.name,
                            kind="email",
                            text=text[:1000],
                            created_at=dt,
                            url="",
                            extra={"folder": folder, "uid": uid_s,
                                   "message_id": hdrs["message_id"]},
                        )
                        if f.matches(item):
                            emitted += 1
                            yield item
                            if progress:
                                progress(emitted)
                            if f.max_items and emitted >= f.max_items:
                                return
                        if f.can_stop(dt):
                            stop_folder = True
                            break
                    if stop_folder:
                        break
                    time.sleep(0.1)

    @staticmethod
    def _split_fetch(fetched) -> list[tuple[str, bytes]]:
        """Split a multi-message FETCH response into (uid, header-bytes).

        imaplib hands back one element per message: b'(UID 123 ...) {len}\r\n<headers>'.
        We only need the UID and the header literal that follows the first CRLF.
        """
        out = []
        for part in fetched or []:
            if not isinstance(part, bytes):
                continue
            m = re.search(rb"UID (\d+)", part)
            if not m:
                continue
            nl = part.find(b"\r\n")
            hdr = part[nl + 2:] if nl != -1 else b""
            out.append((m.group(1).decode(), hdr.rstrip(b"\r\n")))
        return out

    # -- deletion -------------------------------------------------------------------
    def delete_item(self, item: Item) -> None:
        folder = item.extra.get("folder") or "INBOX"
        uid = item.extra.get("uid")
        if not uid:
            raise RuntimeError("item has no IMAP uid (rescan it first)")
        with self._connect() as conn:
            typ, _ = conn.select(f'"{folder}"')
            if typ != "OK":
                # folder vanished — treat as already gone
                return
            conn.uid("STORE", uid, "+FLAGS", "(\\Deleted)")
            try:
                conn.expunge()
            except Exception:  # noqa: BLE001 — some servers auto-expunge
                pass

    def delete_batch(self, items: list[Item]) -> list[bool]:
        """B15: ONE IMAP login per batch — was one per message (1,000 emails meant
        1,000 TLS handshakes + LOGINS, a pattern Gmail/Outlook rate-limit or block).

        Groups items by folder, SELECTs each folder once, marks all UIDs with a
        single STORE and EXPUNEs once. Same return contract as the base class:
        one bool per item, in order. Items without a uid cannot be targeted by
        IMAP and report False.
        """
        out = [False] * len(items)
        by_folder: dict[str, list[tuple[int, Item]]] = {}
        for i, it in enumerate(items):
            if it.extra.get("uid"):
                by_folder.setdefault(it.extra.get("folder") or "INBOX", []).append((i, it))
        try:
            with self._connect() as conn:
                for folder, pairs in by_folder.items():
                    typ, _ = conn.select(f'"{folder}"')
                    if typ != "OK":
                        continue  # folder vanished — treat as already gone
                    seq = ",".join(str(it.extra["uid"]) for _, it in pairs)
                    typ, _ = conn.uid("STORE", seq, "+FLAGS", "(\\Deleted)")
                    if typ != "OK":
                        continue
                    try:
                        conn.expunge()
                    except Exception:  # noqa: BLE001 — some servers auto-expunge
                        pass
                    for i, _ in pairs:
                        out[i] = True
        except Exception:  # noqa: BLE001 — connection-level failure; results stay False
            pass
        return out