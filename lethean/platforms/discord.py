"""Discord connector.

Works with either a *user* token (recommended: sees DMs + every server you're
in — the same way a logged-in desktop browser would) or a *bot* token (only
sees servers the bot was invited to).

Deletion uses the single-message DELETE endpoint, which works for messages of
any age (Discord's bulk-delete endpoint is limited to 14 days). We pace
ourselves and back off on 429s.
"""
from __future__ import annotations

import time
from datetime import datetime

import httpx

from ..filters import Filter
from .base import Connector, Item

API = "https://discord.com/api/v10"


def _parse_ts(s: str) -> datetime:
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


class DiscordConnector(Connector):
    name = "discord"
    display_name = "Discord"
    kinds = ["message", "media", "link"]
    login_hint = (
        "Click Connect and log in as usual in the window that opens \u2014 the token is picked up from the logged-in session automatically. No extensions, no DevTools, no pasting. Advanced fallback: paste a USER token (sees DMs and every server); a BOT token also works but only covers servers it was invited to."
    )
    auth_fields = [
        ("token", "Token (user or bot)"),
        ("token_type", "Token type: user or bot (default user)"),
    ]
    door = {"url": "https://discord.com/login", "mode": "localstorage", "pairs": [["token", "token"]], "defaults": {"token_type": "user"}}
    delete_delay = 0.45

    def _headers(self) -> dict:
        cfg = self.config()
        tok = cfg.get("token", "")
        if not tok:
            raise RuntimeError("No Discord token configured")
        from ..browser import api_headers
        prefix = "Bot " if cfg.get("token_type", "user") == "bot" else ""
        return {**api_headers(), "Authorization": f"{prefix}{tok}",
                "Content-Type": "application/json"}

    def client(self) -> httpx.Client:
        return httpx.Client(base_url=API, headers=self._headers(), timeout=30)

    # -- status ---------------------------------------------------------------
    def status(self) -> dict:
        if not self.config().get("token"):
            return {"authenticated": False, "who": "", "detail": "No token set"}
        try:
            with self.client() as c:
                r = c.get("/users/@me")
                r.raise_for_status()
                me = r.json()
                return {
                    "authenticated": True,
                    "who": f"{me.get('global_name') or me.get('username')} (id {me['id']})",
                    "detail": "",
                }
        except Exception as e:  # noqa: BLE001
            return {"authenticated": False, "who": "", "detail": str(e)[:200]}

    def _my_id(self) -> str:
        with self.client() as c:
            r = c.get("/users/@me")
            r.raise_for_status()
            return r.json()["id"]

    # -- enumeration -----------------------------------------------------------
    def list_items(self, f: Filter, progress=None):
        my_id = self._my_id()
        emitted = 0
        with self.client() as c:
            channels: list[tuple[str, str]] = []  # (channel_id, label)

            # DMs + group DMs
            try:
                r = c.get("/users/@me/channels")
                if r.status_code == 200:
                    for ch in r.json():
                        channels.append((ch["id"], f"DM {ch.get('recipient', {}).get('username', '')}".strip()))
            except Exception:  # noqa: BLE001
                pass

            # server text channels
            try:
                r = c.get("/guilds")
                if r.status_code == 200:
                    for g in r.json():
                        rr = c.get(f"/guilds/{g['id']}/channels")
                        if rr.status_code != 200:
                            continue
                        for ch in rr.json():
                            if ch.get("type") in (0, 5):  # text / thread
                                channels.append((ch["id"], f"#{ch.get('name', '?')} @ {g['name']}"))
            except Exception:  # noqa: BLE001
                pass

            for ch_id, label in channels:
                before = None
                while True:
                    # can_stop ends THIS channel's walk (its remaining pages are
                    # older), but other channels may still hold newer messages.
                    stop_channel = False
                    params = {"limit": 100}
                    if before:
                        params["before"] = before
                    try:
                        r = c.get(f"/channels/{ch_id}/messages", params=params)
                        if r.status_code == 404:
                            break
                        r.raise_for_status()
                    except Exception:
                        break
                    msgs = r.json()
                    if not msgs:
                        break
                    oldest_ts = None
                    for m in msgs:
                        if m.get("author", {}).get("id") != my_id:
                            continue
                        ts = _parse_ts(m["timestamp"])
                        oldest_ts = ts
                        content = (m.get("content") or "").strip()
                        media_urls = [a["url"] for a in (m.get("attachments") or []) if a.get("url")]
                        has_media = bool(media_urls)
                        item = Item(
                            id=m["id"],
                            platform=self.name,
                            kind="media" if has_media else "message",
                            text=content[:1000],
                            created_at=ts,
                            url=f"https://discord.com/channels/{m.get('channel_id', ch_id)}/{m['id']}",
                            extra={"channel_id": ch_id, "label": label,
                                   **({"media_urls": media_urls} if media_urls else {})},
                        )
                        if f.matches(item):
                            emitted += 1
                            yield item
                            if progress:
                                progress(emitted)
                            if f.max_items and emitted >= f.max_items:
                                return
                        if oldest_ts is not None and f.can_stop(oldest_ts):
                            stop_channel = True
                            break
                    if stop_channel:
                        break
                    before = msgs[-1]["id"]
                    time.sleep(0.35)

    # -- deletion ----------------------------------------------------------------
    def delete_item(self, item: Item) -> None:
        with self.client() as c:
            r = c.delete(f"/channels/{item.extra['channel_id']}/messages/{item.id}")
            if r.status_code in (204, 404):
                return
            if r.status_code == 429:
                retry = float(r.headers.get("Retry-After", "1"))
                time.sleep(retry + 0.2)
                r = c.delete(f"/channels/{item.extra['channel_id']}/messages/{item.id}")
                if r.status_code in (204, 404):
                    return
            raise RuntimeError(f"HTTP {r.status_code}: {r.text[:160]}")

    # -- edit (anonymize in place) -------------------------------------------------
    supports_edit = True  # user tokens can edit any message they have permission on

    def edit_item(self, item: Item, text: str) -> None:
        with self.client() as c:
            r = c.patch(f"/channels/{item.extra['channel_id']}/messages/{item.id}",
                        json={"content": text})
            if r.status_code in (200, 204):
                return
            if r.status_code == 404:
                return
            if r.status_code == 403:
                raise RuntimeError("no permission to edit this message "
                                   "(bot tokens can only edit messages they posted)")
            raise RuntimeError(f"HTTP {r.status_code}: {r.text[:160]}")
