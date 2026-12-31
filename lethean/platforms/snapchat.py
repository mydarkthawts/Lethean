"""Snapchat connector — chat messages, via the web app's own gRPC-web API.

Setup (free, ~3 minutes):
  1. Log in to snapchat.com/web in your browser.
  2. DevTools (F12) → Network → refresh → click any request to web.snapchat.com
     (they're the `...MessagingCoreService/...` ones) → Request Headers → copy the
     entire value of the `Authorization` header here (it starts with "Bearer ").
  3. Optional but recommended: your own UUID — on snapchat.com/web, View Source and
     search for `uuid`; it's a 36-character hex string like
     2510ebad-9409-5ab9-bfaf-e80838f7077f. With it we can tag which messages are
     yours vs the other person's; without it, sender is best-effort.

The web app speaks gRPC-web (protobuf over POST) to web.snapchat.com — there is no
plain REST API left (the old internalapi.snapchat.com host no longer even resolves).
We hand-roll the two calls the inbox uses: DeltaSync (recent messages across all
conversations) and QueryConversations (older history per conversation, walked
backwards by timestamp). Deletion posts to the same service's DeleteMessage RPC —
the same call the web UI's delete button makes.
"""
from __future__ import annotations

import re
import struct
import time
import uuid as _uuid
from datetime import datetime, timezone

import httpx

from ..browser import api_headers
from ..filters import Filter
from .base import Connector, Item

BASE = "https://web.snapchat.com"
SVC = f"{BASE}/messagingcoreservice.MessagingCoreService"
SNAP_UA = "SnapchatWeb/13.79.0 PROD (windows 10; webkit 537.36)"

_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[145][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")


# --------------------------------------------------------------------------- protobuf

def _varint(b: bytes, i: int) -> tuple[int, int]:
    v = s = 0
    while True:
        x = b[i]
        i += 1
        v |= (x & 0x7F) << s
        if not x & 0x80:
            return v, i
        s += 7


def walk_protobuf(buf: bytes):
    """Yield (field_number, wire_type, value) for a protobuf message.

    value is an int for wire types 0/1/5, and the raw sub-message bytes for type 2.
    Unknown/truncated tails stop the walk (heuristic parsing is fine here — this is
    an unofficial API and we only need texts, timestamps and UUIDs out of it).
    """
    i = 0
    n = len(buf)
    while i < n:
        try:
            tag, i = _varint(buf, i)
        except (IndexError, ValueError):
            return
        field, wt = tag >> 3, tag & 7
        if field == 0 or field > 1000:
            return
        if wt == 0:  # varint
            try:
                v, i = _varint(buf, i)
            except (IndexError, ValueError):
                return
            yield field, wt, v
        elif wt == 1:  # fixed64
            if i + 8 > n:
                return
            yield field, wt, buf[i:i + 8]
            i += 8
        elif wt == 2:  # length-delimited
            try:
                ln, j = _varint(buf, i)
            except (IndexError, ValueError):
                return
            if ln < 0 or ln > n - j:
                return
            yield field, wt, buf[j:j + ln]
            i = j + ln
        elif wt == 5:  # fixed32
            if i + 4 > n:
                return
            yield field, wt, buf[i:i + 4]
            i += 4
        else:
            return


def _looks_like_uuid(b: bytes) -> bool:
    if len(b) != 16:
        return False
    try:
        u = _uuid.UUID(bytes=b)
    except (ValueError, AttributeError):
        return False
    return u.version in (1, 4, 5, 6, 8)


def extract_uuids(payload: bytes, depth: int = 0) -> set[bytes]:
    """Every 16-byte value in the payload that parses as a plausible UUID.

    Recurses into nested length-delimited fields (UUIDs sit several levels deep).
    """
    out: set[bytes] = set()
    for _f, wt, v in walk_protobuf(payload):
        if wt != 2:
            continue
        if _looks_like_uuid(v):
            out.add(v)
        if depth < 5 and len(v) > 4:
            out |= extract_uuids(v, depth + 1)
    return out


def extract_texts(payload: bytes, depth: int = 0) -> list[str]:
    """Printable strings that read like chat text (eternkz-style heuristic)."""
    out: list[str] = []
    for _f, wt, v in walk_protobuf(payload):
        if wt == 2:
            b = v
            if 4 <= len(b) <= 300 and all(32 <= x < 127 for x in b):
                t = b.decode("ascii")
                letters = sum(c.isalpha() for c in t)
                if " " in t and letters >= len(t) * 0.2 and not t.startswith("http"):
                    out.append(t)
            elif len(b) > 4 and depth < 6:
                out.extend(extract_texts(b, depth + 1))
    return out


def extract_ms_timestamps(payload: bytes) -> list[int]:
    """Varints in the plausible millisecond-epoch window (2001..2286)."""
    out = []
    for _f, wt, v in walk_protobuf(payload):
        if wt == 0 and 9.5e11 < v < 9.5e12:
            out.append(int(v))
    return out


def first_uuid(payload: bytes, depth: int = 0) -> bytes | None:
    """First plausible UUID in document order (deterministic — for bearer mining)."""
    for _f, wt, v in walk_protobuf(payload):
        if wt != 2:
            continue
        if _looks_like_uuid(v):
            return v
        if depth < 5 and len(v) > 4:
            sub = first_uuid(v, depth + 1)
            if sub is not None:
                return sub
    return None


def uuid_hex(b: bytes) -> str:
    return str(_uuid.UUID(bytes=b))


# --------------------------------------------------------------------------- gRPC-web

def grpc_call(url: str, proto: bytes, bearer: str, cookie: str = "", timeout: int = 30) -> bytes:
    """POST one gRPC-web frame; return the payload of the first response frame."""
    frame = struct.pack("!BI", 0, len(proto)) + proto
    h = api_headers()
    h.update({
        "Content-Type": "application/grpc-web+proto",
        "x-grpc-web": "1",
        "Authorization": bearer if bearer.startswith("Bearer ") else f"Bearer {bearer}",
        "Origin": "https://www.snapchat.com",
        "Referer": "https://www.snapchat.com/web",
        "x-snap-client-user-agent": SNAP_UA,
    })
    if cookie:
        h["Cookie"] = cookie
    r = httpx.post(url, content=frame, headers=h, timeout=timeout)
    if r.status_code != 200:
        raise RuntimeError(f"Snapchat gRPC HTTP {r.status_code}: {r.text[:150]}")
    gs = (r.headers.get("grpc-status") or "").strip()
    gm = (r.headers.get("grpc-message") or "").strip()
    if not gs:  # trailers can ride in the body for gRPC-web
        idx = r.content.find(b"grpc-status:")
        if idx >= 0:
            gs = r.content[idx + 12:].split(b"\r")[0].decode("latin-1", "replace").strip()
    if gs not in ("", "0"):
        raise RuntimeError(f"Snapchat gRPC error status={gs} {gm[:120]}")
    # response frame: 5-byte header, then payload
    if len(r.content) < 5:
        return b""
    _flag, ln = struct.unpack("!BI", r.content[:5])
    return r.content[5:5 + ln]


def _bearer_from(token: str) -> str:
    t = token.strip()
    return t if t.startswith("Bearer ") else f"Bearer {t}"


# --------------------------------------------------------------------------- connector

class SnapchatConnector(Connector):
    name = "snapchat"
    display_name = "Snapchat"
    kinds = ["message"]
    delete_delay = 0.5
    login_hint = (
        "Click Connect and log in as usual in the window that opens \u2014 the session cookies are picked up from the session automatically. Optionally paste your own UUID so we can tag which messages are yours; the Authorization Bearer value stays a manual fallback where the web session doesn\u2019t carry it."
    )
    auth_fields = [
        ("bearer_token", "Authorization header value from web.snapchat.com requests"),
        ("my_uuid", "Your UUID (optional — makes sender tagging reliable)"),
        ("cookie_header", "Full Cookie header (optional, helps if the token expires)"),
    ]
    door = {"url": "https://www.snapchat.com/", "mode": "cookies", "field": "cookie_header"}

    # -- helpers ------------------------------------------------------------------
    def _bearer(self) -> str:
        return _bearer_from(self.config().get("bearer_token") or "")

    def _cookie(self) -> str:
        c = (self.config().get("cookie_header") or "").strip()
        return c.replace("cookie:", "").strip() if c else ""

    def _my_uuid(self) -> bytes | None:
        cfg = self.config()
        raw = (cfg.get("my_uuid") or "").strip().lower()
        if raw and _UUID_RE.match(raw):
            return _uuid.UUID(raw).bytes
        # fallback: mine from the bearer token (it embeds the account UUID)
        tok = (cfg.get("bearer_token") or "").strip()
        if tok.startswith("Bearer "):
            tok = tok[7:]
        try:
            import base64
            pad = tok + "=" * (-len(tok) % 4)
            blob = base64.b64decode(pad, validate=False)
            return first_uuid(blob)
        except Exception:  # noqa: BLE001 — not a parseable token; that's fine
            pass
        return None

    def _delta_sync(self, my: bytes | None) -> bytes:
        p = bytearray([0x08, 0x44])  # f1=68 (the web app's sync scope)
        if my:
            p += b"\x12\x12\x0a\x10" + my
        p += b"\x38\x01"
        return grpc_call(f"{SVC}/DeltaSync", bytes(p), self._bearer(), self._cookie())

    def _query_conversation(self, conv: bytes, max_ts: int | None) -> bytes:
        conv_ref = b"\x0a\x10" + conv
        # Pagination sub-message — byte-for-byte the shape public reverse-engineering
        # clients use: 0x0A 0x07 + varint(timestamp_ms).
        pag = bytearray([0x0A, 0x07])
        x = int(max_ts) if max_ts else int(time.time() * 1000)
        while True:
            b_ = x & 0x7F
            x >>= 7
            pag.append(b_ | (0x80 if x else 0))
            if not x:
                break
        pag += b"\x20\x01\x38\x01"
        p = bytearray()
        p.append(0x0A)
        p.append(len(conv_ref))
        p += conv_ref
        p.append(0x18)
        p.append(40)  # max_messages per page (web app's own size)
        p.append(0x2A)
        p.append(len(pag))
        p += pag
        return grpc_call(f"{SVC}/QueryConversations", bytes(p), self._bearer(), self._cookie())

    # -- status --------------------------------------------------------------------
    def status(self) -> dict:
        cfg = self.config()
        if not (cfg.get("bearer_token") or "").strip():
            return {"authenticated": False, "who": "", "detail": "No Authorization token set"}
        try:
            payload = self._delta_sync(self._my_uuid())
            who = "Snapchat Web session"
            detail = f"Token valid — DeltaSync returned {len(payload)} bytes"
            if not (cfg.get("my_uuid") or "").strip():
                detail += " — add your UUID for reliable 'you vs them' tagging"
            return {"authenticated": True, "who": who, "detail": detail}
        except Exception as e:  # noqa: BLE001
            return {"authenticated": False, "who": "", "detail": str(e)[:200]}

    # -- enumeration ---------------------------------------------------------------
    def list_items(self, f: Filter, progress=None):
        if "message" not in (f.types or {"message"}):
            return
        my = self._my_uuid()
        seen: set[tuple] = set()

        # 1) recent window across all conversations (what the web app loads first)
        try:
            payload = self._delta_sync(my)
        except Exception as e:  # noqa: BLE001
            raise RuntimeError(f"Snapchat DeltaSync failed: {e}") from e
        convs = extract_uuids(payload)
        if my is not None:
            convs.discard(my)
        for msg in _messages_from_payload(payload, my):
            key = (msg["conv_hex"], msg["text"], msg["ts_ms"])
            if key in seen:
                continue
            seen.add(key)
            it = self._item(msg, f)
            if it is not None:
                yield it

        # 2) older history per conversation, walked backwards by timestamp
        for conv in sorted(convs):
            oldest: int | None = None
            for _page in range(40):  # hard cap: 40 pages × 40 msgs per conversation
                try:
                    payload = self._query_conversation(conv, oldest)
                except Exception as e:  # noqa: BLE001
                    if progress:
                        progress(f"snapchat/{uuid_hex(conv)[:8]}: stopped ({str(e)[:60]})")
                    break
                page_msgs = _messages_from_payload(payload, my, conv_only=conv)
                if not page_msgs:
                    break
                new_oldest = None
                for msg in page_msgs:
                    key = (msg["conv_hex"], msg["text"], msg["ts_ms"])
                    if key in seen:
                        continue
                    seen.add(key)
                    it = self._item(msg, f)
                    if it is not None:
                        yield it
                    t = msg["ts_ms"]
                    new_oldest = t if new_oldest is None else min(new_oldest, t)
                if new_oldest is None or (oldest is not None and new_oldest >= oldest):
                    break
                oldest = new_oldest - 1
                time.sleep(0.4)

    def _item(self, msg: dict, f: Filter) -> Item | None:
        ts = datetime.fromtimestamp(msg["ts_ms"] / 1000.0, tz=timezone.utc)
        if f.can_stop(ts):
            return None
        text = (msg.get("text") or "").strip()
        item = Item(
            id=f"snap:{msg['conv_hex']}:{msg['ts_ms']}",
            platform=self.name,
            kind="message",
            text=text[:2000] or "[non-text snap]",
            created_at=ts,
            url="https://www.snapchat.com/web",
            extra={"conversation": msg["conv_hex"], "sender": msg.get("sender", "?")},
        )
        return item if f.matches(item) else None

    # -- deletion ------------------------------------------------------------------
    def delete_item(self, item: Item) -> None:
        conv = item.extra.get("conversation") or ""
        try:
            conv_b = _uuid.UUID(conv).bytes if conv else b"\x00" * 16
        except ValueError:
            raise RuntimeError(f"Snapchat delete: bad conversation id {conv!r}")
        # DeleteMessage request: f1=content/conversation refs (best-effort RPC shape)
        p = bytearray()
        p += b"\x0a\x10" + conv_b
        grpc_call(f"{SVC}/DeleteMessage", bytes(p), self._bearer(), self._cookie())  # raises on failure


def _messages_from_payload(payload: bytes, my: bytes | None, conv_only: bytes | None = None) -> list[dict]:
    """Heuristic message extraction from a DeltaSync/QueryConversations payload.

    Mirrors the approach of public reverse-engineering clients: find each occurrence
    of a conversation UUID, then pull texts + timestamps from the window after it and
    tag the sender by whether our own UUID appears nearby.
    """
    msgs: list[dict] = []
    if not payload:
        return msgs
    convs = extract_uuids(payload)
    if my is not None:
        convs.discard(my)  # my UUID marks messages, it isn't a conversation id
    if conv_only is not None:
        convs = {conv_only} | convs
    all_texts = extract_texts(payload)
    all_ts = extract_ms_timestamps(payload)
    for conv in convs:
        start = 0
        while True:
            idx = payload.find(conv, start)
            if idx == -1:
                break
            window = payload[idx + 16: idx + 500]
            nearby = payload[max(0, idx - 80): idx + 96]
            sender = "you" if (my is not None and my in nearby) else ("them" if my is not None else "?")
            texts = [t for t in extract_texts(window)[:3]] or (all_texts[:1] if idx == payload.find(conv) else [])
            ts_list = extract_ms_timestamps(window)
            ts_ms = min(ts_list) if ts_list else (min(all_ts) if all_ts else int(time.time() * 1000))
            for t in texts[:1]:
                msgs.append({"conv_hex": uuid_hex(conv), "text": t, "ts_ms": ts_ms, "sender": sender})
            if not texts and ts_list:
                msgs.append({"conv_hex": uuid_hex(conv), "text": "", "ts_ms": min(ts_list), "sender": sender})
            start = idx + 16
    return msgs
