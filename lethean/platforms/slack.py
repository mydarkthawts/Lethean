"""Slack connector — official Web API with a *user* token (xoxp-...).

Slack has no useful cookie-based web API, so we use the official one — free for
personal use: create your own app at api.slack.com/apps,
add the scopes below, install it to your workspace, and paste the xoxp token.

Setup (one time, ~3 minutes):
  1. https://api.slack.com/apps → "Create New App" → From your workspace.
  2. OAuth & Permissions → add *user* scopes:
       channels:history  groups:history  im:history  mpim:history
       chat:write        users:read
  3. Install App → copy the User Token (starts with xoxp-).

Enumerates messages in every channel/DM you can see and deletes them with
chat.delete.
"""
from __future__ import annotations

import time
from datetime import datetime, timezone

import httpx

from ..filters import Filter
from .base import Connector, Item

API = "https://slack.com/api"


def _ts_to_dt(ts: str) -> datetime:
    """Slack ts '1690000000.123456' → aware UTC datetime."""
    return datetime.fromtimestamp(float(ts), tz=timezone.utc)


class SlackConnector(Connector):
    name = "slack"
    display_name = "Slack"
    kinds = ["message"]
    delete_delay = 0.45
    login_hint = (
        "Create a free app at api.slack.com/apps with user scopes channels:history, "
        "groups:history, im:history, mpim:history, chat:write, users:read — install it to "
        "your workspace and paste the xoxp- User Token here."
    )
    auth_fields = [
        ("token", "User token (xoxp-...)"),
    ]

    def _client(self) -> httpx.Client:
        tok = self.config().get("token", "")
        if not tok:
            raise RuntimeError("No Slack token set")
        from ..browser import api_headers
        return httpx.Client(base_url=API,
                            headers={**api_headers(), "Authorization": f"Bearer {tok}"},
                            timeout=30)

    def _call(self, c: httpx.Client, method: str, path: str, **kw) -> dict:
        r = c.post(path, json=kw.get("json", {}), params=kw.get("params", {}))
        data = r.json()
        if not data.get("ok"):
            raise RuntimeError(f"{path}: {data.get('error', 'unknown error')}")
        return data

    # -- status -----------------------------------------------------------------
    def status(self) -> dict:
        cfg = self.config()
        if not cfg.get("token"):
            return {"authenticated": False, "who": "", "detail": "No token set"}
        try:
            with self._client() as c:
                data = self._call(c, "POST", "/auth.test")
            who = f"@{data.get('user', '')}"
            team = data.get("team_name", "")
            return {"authenticated": True, "who": who,
                    "detail": f"workspace {team}" if team else f"user id {data.get('user_id', '')}"}
        except Exception as e:  # noqa: BLE001
            return {"authenticated": False, "who": "", "detail": str(e)[:200]}

    # -- enumeration ---------------------------------------------------------------
    def _channels(self, c: httpx.Client) -> list[tuple[str, str]]:
        out: list[tuple[str, str]] = []
        cursor = None
        while True:
            params = {"types": "public_channel,private_channel,im,mpim",
                      "exclude_archived": "true", "limit": 1000}
            if cursor:
                params["cursor"] = cursor
            data = self._call(c, "POST", "/conversations.list", params=params)
            for ch in data.get("channels", []):
                out.append((ch["id"], ch.get("name") or ch.get("username") or ch["id"]))
            cursor = (data.get("response_metadata") or {}).get("next_cursor")
            if not cursor:
                break
            time.sleep(0.3)
        return out

    def _channel_history(self, c: httpx.Client, channel: str) -> list[dict]:
        """All messages in one channel, oldest → newest (for global re-sort)."""
        msgs: list[dict] = []
        oldest = None
        while True:
            params: dict = {"channel": channel, "limit": 1000}
            if oldest:
                params["oldest"] = oldest
            data = self._call(c, "POST", "/conversations.history", params=params)
            batch = data.get("messages") or []
            if not batch:
                break
            msgs.extend(batch)
            if len(batch) < 1000:
                break
            oldest = data.get("oldest", batch[-1].get("ts"))
            if not oldest:
                break
            time.sleep(0.3)
        return msgs

    def list_items(self, f: Filter, progress=None):
        collected: list[tuple[datetime, str, str, dict]] = []  # (dt, id, text, extra)
        with self._client() as c:
            for cid, cname in self._channels(c):
                for m in self._channel_history(c, cid):
                    if m.get("type") != "message" or not m.get("ts"):
                        continue
                    dt = _ts_to_dt(m["ts"])
                    text = (m.get("text") or "").replace("<@", "@")
                    collected.append((dt, f"{cid}:{m['ts']}", text[:1000],
                                      {"channel": cname,
                                       "user": m.get("user", ""),
                                       "bot": m.get("subtype") == "bot_message"}))
        collected.sort(key=lambda t: t[0], reverse=True)  # newest first
        emitted = 0
        for dt, mid, text, extra in collected:
            item = Item(
                id=mid,
                platform=self.name,
                kind="message",
                text=text,
                created_at=dt,
                url="",
                extra={k: v for k, v in extra.items() if isinstance(v, (str, int, float, bool))},
            )
            if f.matches(item):
                emitted += 1
                yield item
                if progress:
                    progress(emitted)
                if f.max_items and emitted >= f.max_items:
                    return
            if f.can_stop(dt):
                return

    # -- deletion -------------------------------------------------------------------
    def delete_item(self, item: Item) -> None:
        channel, ts = item.id.split(":", 1)
        with self._client() as c:
            r = c.post("/chat.delete", json={"channel": channel, "ts": ts})
            data = r.json()
            if data.get("ok"):
                return
            if data.get("error") in ("message_not_found", "not_in_channel", "is_archived"):
                return  # already gone
            raise RuntimeError(data.get("error", f"HTTP {r.status_code}"))

    # -- edit (anonymize in place) -------------------------------------------------
    supports_edit = True

    def edit_item(self, item: Item, text: str) -> None:
        channel, ts = item.id.split(":", 1)
        with self._client() as c:
            r = c.post("/chat.update", json={"channel": channel, "ts": ts, "text": text})
            data = r.json()
            if data.get("ok"):
                return
            if data.get("error") in ("message_not_found", "not_in_channel", "is_archived"):
                return  # already gone
            raise RuntimeError(data.get("error", f"HTTP {r.status_code}"))