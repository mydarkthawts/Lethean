"""Claude (claude.ai) connector — Anthropic's private web API, driven by your browser session.

How it works:
  * `GET /api/organizations` (cookie auth) lists your orgs — we take the first one
    (or a specific id you paste into the `org_id` field).
  * `GET /api/organizations/{org}/chat_conversations` returns every conversation
    in one call: uuid, name, summary, created_at, updated_at.
  * Deletion is a plain `DELETE /api/organizations/{org}/chat_conversations/{uuid}` —
    the same call the web app makes when you hit Delete on a chat.

Caveats:
  * claude.ai sits behind Cloudflare; if your cookie gets challenged, re-paste it.
  * We match on conversation name + summary (the list API doesn't return message bodies).
"""
from __future__ import annotations

from datetime import datetime, timezone

from ..filters import Filter
from .ai_chat_base import CookieConnector, parse_ts
from .base import Item


class ClaudeConnector(CookieConnector):
    name = "claude"
    display_name = "Claude"
    handoff_url = "https://claude.ai/"  # round 25: login wall the owner passes in the handoff window
    base_url = "https://claude.ai"
    delete_delay = 1.0
    auth_fields = [
        ("cookie", "Cookie header (full value)"),
        ("org_id", "Organization ID (optional — auto-detected if blank)"),
    ]
    login_hint = (
        "Log in to claude.ai normally, then DevTools (F12) → Network → refresh → click any request to "
        "`claude.ai/api/...` → Request Headers → copy the full value of `cookie`. The Organization ID is optional: "
        "if you leave it blank we look it up automatically."
    )

    # -- session ---------------------------------------------------------------
    def _org_id(self, c) -> str:
        cfg = self.config()
        if (cfg.get("org_id") or "").strip():
            return cfg["org_id"].strip()
        data = self._get_json(c, "/api/organizations")
        orgs = data if isinstance(data, list) else (data.get("organizations") or data.get("items") or [])
        if not orgs:
            raise RuntimeError("no organizations found — is the cookie from a logged-in claude.ai session?")
        return str(orgs[0].get("id") or orgs[0].get("uuid") or "")

    def _check_session(self, c) -> tuple[str, str]:
        data = self._get_json(c, "/api/organizations")
        orgs = data if isinstance(data, list) else (data.get("organizations") or data.get("items") or [])
        if not orgs:
            raise RuntimeError("no organizations found — session may be expired")
        first = orgs[0]
        who = first.get("name") or "Claude account"
        user = first.get("user") or {}
        email = user.get("email") if isinstance(user, dict) else None
        return (f"{who} ({email})" if email else str(who)), f"{len(orgs)} organization(s); using {first.get('id', '?')}"

    # -- enumeration -------------------------------------------------------------
    def list_items(self, f: Filter, progress=None):
        with self._client() as c:
            org = self._org_id(c)
            data = self._get_json(c, f"/api/organizations/{org}/chat_conversations")
            convs = data if isinstance(data, list) else (data.get("conversations") or data.get("items") or [])

        # Newest first by creation date so Filter.can_stop is safe.
        def sort_key(cv):
            return parse_ts(cv.get("created_at")) or parse_ts(cv.get("updated_at")) or datetime.min.replace(tzinfo=timezone.utc)

        convs = sorted(convs, key=sort_key, reverse=True)
        emitted = 0
        for cv in convs:
            uuid = str(cv.get("uuid") or "").strip()
            if not uuid:
                continue
            ts = parse_ts(cv.get("created_at")) or parse_ts(cv.get("updated_at")) or datetime.now(timezone.utc)
            name = (cv.get("name") or cv.get("title") or "").strip()
            summary = (cv.get("summary") or "").strip()
            text = f"{name}\n{summary}".strip()
            item = Item(
                id=uuid,
                platform=self.name,
                kind="chat",
                text=text[:1000],
                created_at=ts,
                url=f"https://claude.ai/c/{uuid}",
                extra={"title": name},
            )
            if f.matches(item):
                emitted += 1
                yield item
                if progress:
                    progress(emitted)
                if f.max_items and emitted >= f.max_items:
                    return
            if f.can_stop(ts):
                return

    # -- deletion -----------------------------------------------------------------
    def delete_item(self, item: Item) -> None:
        with self._client() as c:
            org = self._org_id(c)
            r = c.delete(f"/api/organizations/{org}/chat_conversations/{item.id}")
            if r.status_code in (200, 204):
                return
            if r.status_code == 404:
                return  # already gone
            raise RuntimeError(f"HTTP {r.status_code}: {r.text[:160]}")
