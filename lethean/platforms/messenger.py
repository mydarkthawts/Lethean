"""Facebook Messenger connector.

Talks to Meta's Graph API with a user access token — the same kind of token
the Facebook connector uses (same free Meta app; make sure it requests
messaging permissions when you generate it). If you already connected
Facebook, paste that token here and it usually just works. Lists the messages
in your conversations (both directions, tagged yours vs theirs) and deletes
them one by one.
"""
from __future__ import annotations

import time
from datetime import datetime, timezone

import httpx

from ..browser import user_agent
from ..filters import Filter
from .base import Connector, Item, paging_next, request_with_ratelimit

GRAPH = "https://graph.facebook.com/v21.0"
FIELDS = "participants,updated_time,messages.limit(50){message,from,created_time}"


class MessengerConnector(Connector):
    name = "messenger"
    display_name = "Facebook Messenger"
    kinds = ["message"]
    delete_delay = 0.4
    login_hint = (
        "Paste a user access token — the Facebook connector's token works if it was generated with messaging "
        "permissions (same free Meta app at developers.facebook.com). Lists every conversation and the messages in it; "
        "deletion removes individual messages via DELETE /{message-id}."
    )
    auth_fields = [("token", "User access token")]

    # -- config helpers -----------------------------------------------------------
    def _headers(self) -> dict:
        tok = (self.config().get("token") or "").strip()
        if not tok:
            raise RuntimeError("No token set")
        return {"Authorization": f"Bearer {tok}", "User-Agent": user_agent()}

    # -- status ---------------------------------------------------------------------
    def status(self) -> dict:
        cfg = self.config()
        if not cfg.get("token"):
            return {"authenticated": False, "who": "", "detail": "No token set"}
        try:
            r = httpx.get(f"{GRAPH}/me", headers=self._headers(), timeout=30)
            if r.status_code == 401:
                return {"authenticated": False, "who": "", "detail": "Token rejected (401) — re-generate it"}
            r.raise_for_status()
            me = r.json()
            cfg["me_id"] = me.get("id", "")
            self.save_config(cfg)
            return {"authenticated": True, "who": me.get("name", "?"), "detail": ""}
        except Exception as e:  # noqa: BLE001
            return {"authenticated": False, "who": "", "detail": str(e)[:200]}

    # -- enumeration ---------------------------------------------------------------
    def list_items(self, f: Filter, progress=None):
        emitted = 0
        me_id = self.config().get("me_id") or ""
        c = httpx.Client(timeout=30)

        def emit(m: dict, participants: str) -> tuple[Item | None, bool]:
            """Build the Item for one message; (item-or-None, stop-scan?)."""
            nonlocal emitted
            ts = None
            if m.get("created_time"):
                try:
                    ts = datetime.fromtimestamp(float(m["created_time"]), tz=timezone.utc)
                except (TypeError, ValueError):
                    pass
            frm = (m.get("from") or {}).get("name", "?")
            mine = me_id and str((m.get("from") or {}).get("id", "")) == str(me_id)
            item = Item(
                id=f"msg:{m['id']}",
                platform=self.name,
                kind="message",
                text=(f"{'You' if mine else frm} ({participants}): {(m.get('message') or '').strip()}").strip()[:1000],
                created_at=ts or datetime.now(timezone.utc),
                url="",
                extra={"message_id": m["id"], "from_me": bool(mine)},
            )
            if f.matches(item):
                emitted += 1
                if progress:
                    progress(emitted)
                stop = f.max_items is not None and emitted >= f.max_items
                return item, stop
            if ts and f.can_stop(ts):
                return None, True
            return None, False

        try:
            # /me/conversations is the documented path; fall back to the flat /me/messages edge if blocked
            url, params = f"{GRAPH}/me/conversations", {"fields": FIELDS, "limit": 50}
            convs, flat = [], []
            while url:
                r = request_with_ratelimit(c, "GET", url, params=params)
                if r.status_code == 401:
                    raise RuntimeError("Token rejected (401) — re-generate it")
                if r.status_code != 200:
                    err = ((r.json().get("error") or {}).get("message", r.text[:120])
                           if r.headers.get("content-type", "").startswith("application/json") else r.text[:120])
                    if url.endswith("/me/conversations") and not flat:
                        url, params = f"{GRAPH}/me/messages", {"limit": 50}
                        continue
                    raise RuntimeError(f"Messenger scan failed: {err}")
                data = r.json()
                (flat if url.endswith("/me/messages") else convs).extend(data.get("data") or [])
                nxt = paging_next((data.get("paging") or {}).get("next"))
                url, params = nxt if nxt else (None, {})
                time.sleep(0.2)

            if flat:
                for m in flat:
                    item, stop = emit(m, "direct message")
                    if item:
                        yield item
                    if stop:
                        return
                return

            for conv in convs:
                participants = ", ".join(p.get("name", "?") for p in (conv.get("participants") or {}).get("data", []))
                msgs = (conv.get("messages") or {}).get("data", []) or []
                if not msgs and conv.get("message_id"):
                    # conversation edge without expanded messages — single-message conversations
                    mid = conv["message_id"]
                    try:
                        mr = request_with_ratelimit(c, "GET", f"{GRAPH}/{mid}",
                                                    params={"fields": "message,from,created_time"})
                        if mr.status_code == 200:
                            msgs = [mr.json()]
                    except Exception:  # noqa: BLE001
                        pass
                for m in msgs:
                    item, stop = emit(m, participants)
                    if item:
                        yield item
                    if stop:
                        return
        finally:
            c.close()

    # -- deletion ------------------------------------------------------------------
    def delete_item(self, item: Item) -> None:
        mid = str(item.extra.get("message_id") or item.id.split(":", 1)[1])
        r = httpx.delete(f"{GRAPH}/{mid}", headers=self._headers(), timeout=30)
        if r.status_code in (200, 204):
            d = r.json() if r.content else {}
            if isinstance(d, dict) and not d.get("success"):
                raise RuntimeError(f"Messenger delete failed: {d}")
            return
        if r.status_code == 404:
            return  # already gone
        err = ((r.json().get("error") or {}).get("message", r.text[:120])
               if r.headers.get("content-type", "").startswith("application/json") else r.text[:120])
        raise RuntimeError(f"Messenger delete failed ({r.status_code}): {err}")
