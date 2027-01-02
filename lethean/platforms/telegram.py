"""Telegram connector — the real MTProto protocol via Telethon (optional dependency).

pip install telethon   # pure Python, works on macOS / Linux / Windows

First login:
  1. api_id + api_hash: https://my.telegram.org → API developers (free, one time).
  2. Paste those plus your phone number (international format, e.g. +15551234567),
     then click Connect and enter the 5-digit code Telegram sends you.
  3. The session is saved to lethean-data/telegram-<profile>.session (one per profile) —
     from then on no codes are needed until you log out elsewhere or delete the file.

We enumerate *messages you sent* (outgoing) across every chat, group, channel and
Saved Messages, with Telegram's own date filtering (min_date/max_date). Deletion
uses client.delete_messages — the same call the official apps make. In groups where
you can't delete your own messages (no permission), each error is counted, not fatal.
"""
from __future__ import annotations

import asyncio
import os
import queue as _queue
import threading
from datetime import datetime, timezone
from pathlib import Path

from ..filters import Filter
from .base import Connector, Item


def _data_dir() -> Path:
    d = Path(os.environ.get("LTHEAN_DATA_DIR") or "lethean-data")
    d.mkdir(parents=True, exist_ok=True)
    return d


def _tag(entity) -> str:
    """Stable per-namespace tag for a Telethon input entity (ids collide across namespaces)."""
    return {"InputUser": "u", "InputChat": "g", "InputChannel": "c"}.get(type(entity).__name__, "p")


class TelegramConnector(Connector):
    name = "telegram"
    display_name = "Telegram"
    kinds = ["message"]
    delete_delay = 0.3
    login_hint = (
        "Get api_id/api_hash once at my.telegram.org → API developers. Paste them with your phone number "
        "(international format), click Connect, then enter the 5-digit code Telegram sends you in the `code` field "
        "and click Connect again. The session is kept locally afterwards — no more codes needed."
    )
    auth_fields = [
        ("api_id", "api_id (my.telegram.org)"),
        ("api_hash", "api_hash (my.telegram.org)"),
        ("phone", "Phone number (+15551234567)"),
        ("code", "Login code (first time only)"),
        ("password", "2FA password (only if you have two-step verification)"),
    ]

    # -- client -----------------------------------------------------------------
    @staticmethod
    def _telethon():
        try:
            import telethon  # noqa: F401
            from telethon import TelegramClient
            return TelegramClient
        except ImportError as e:
            raise RuntimeError("pip install telethon   (optional dependency)") from e

    def _session_path(self) -> str:
        # One session file per profile — two Telegram accounts (e.g. you + a
        # family profile) must not overwrite each other's logged-in state.
        p = _data_dir() / f"telegram-{self.account}.session"
        legacy = _data_dir() / "telegram.session"
        if not p.exists() and legacy.exists():
            # One-time migration from the pre-per-profile build, which shared a
            # single telegram.session — copy it over so existing logins survive.
            try:
                import shutil
                shutil.copyfile(legacy, p)
            except OSError:
                pass
        return str(p)

    def _make_client(self):
        cfg = self.config()
        api_id, api_hash = cfg.get("api_id", ""), cfg.get("api_hash", "")
        if not api_id or not api_hash:
            raise RuntimeError("api_id / api_hash not set")
        TelegramClient = self._telethon()
        return TelegramClient(self._session_path(), int(api_id), api_hash)

    async def _start(self, client) -> None:
        cfg = self.config()
        code = (cfg.get("code") or "").strip()
        password = (cfg.get("password") or "").strip() or None

        def code_cb(code_type=None):
            if not code:
                raise RuntimeError(
                    "Enter the 5-digit Telegram code in the `code` field and click Connect again"
                )
            return code

        try:
            await client.start(phone=cfg.get("phone", ""), code_callback=code_cb, password=password)
        except Exception as e:  # noqa: BLE001 — Telethon raises PasswordNeededError etc.
            if password and "password" in type(e).__name__.lower():
                raise RuntimeError(f"2FA password wrong: {e}") from e
            raise

    @staticmethod
    def _run(coro):
        return asyncio.run(coro)

    # -- status -----------------------------------------------------------------
    def status(self) -> dict:
        cfg = self.config()
        if not cfg.get("api_id") or not cfg.get("api_hash"):
            return {"authenticated": False, "who": "", "detail": "No api_id/api_hash set"}

        async def go():
            client = self._make_client()
            try:
                await self._start(client)
                me = await client.get_me()
                who = ((me.first_name or "") + " " + (me.last_name or "")).strip()
                return who or (f"@{me.username}" if me.username else str(me.id))
            finally:
                await client.disconnect()

        try:
            who = self._run(go())
            return {"authenticated": True, "who": who, "detail": "MTProto session ok"}
        except Exception as e:  # noqa: BLE001
            return {"authenticated": False, "who": "", "detail": str(e)[:200]}

    # -- enumeration ---------------------------------------------------------------
    def list_items(self, f: Filter, progress=None):
        """Walk every dialog and yield your outgoing messages.

        Telegram applies the date window server-side (min_date/max_date), which is
        exactly what Filter.since/until express — so no early-stop bookkeeping is
        needed across dialogs (they interleave in time).
        """
        emitted = 0
        stop = threading.Event()  # B16: set when the consumer goes away
        min_date, max_date = f.since_dt(), f.until_dt()

        async def walk():
            client = self._make_client()
            try:
                await self._start(client)
                async for dialog in client.iter_dialogs():
                    if stop.is_set():  # B16: consumer gone — stop the walk
                        return
                    if not dialog.id:
                        continue
                    tag = _tag(dialog.input_entity)
                    url_base = (f"https://t.me/{dialog.username}"
                                if dialog.username else f"https://t.me/c/{abs(int(dialog.id))}")
                    async for msg in client.iter_messages(dialog.entity, outgoing=True,
                                                         min_date=min_date, max_date=max_date):
                        if stop.is_set():  # B16: consumer gone — stop the walk
                            return
                        text = (msg.text or "").strip()
                        if not text and msg.media is not None:
                            text = f"[{type(msg.media).__name__}]"
                        ts = msg.date.astimezone(timezone.utc) if msg.date else datetime.now(timezone.utc)
                        yield Item(
                            id=f"{tag}{dialog.id}:{msg.id}",
                            platform=self.name,
                            kind="message",
                            text=text[:1000],
                            created_at=ts,
                            url=f"{url_base}/{msg.id}",
                            extra={"chat_id": str(dialog.id), "chat_title": dialog.title or "", "tag": tag},
                        )
            finally:
                await client.disconnect()

        async def go():
            async for it in walk():
                if stop.is_set():  # B16: don't feed a queue nobody reads
                    break
                q.put(it)

        # Bridge the async walk to this sync generator via a worker thread + queue:
        # flat memory, live progress, and the client always disconnects (finally).
        q: _queue.Queue = _queue.Queue()
        sentinel = object()

        def runner():
            try:
                asyncio.run(go())
            finally:
                q.put(sentinel)

        worker = threading.Thread(target=runner, daemon=True)
        worker.start()
        try:
            while True:
                it = q.get()
                if it is sentinel:
                    break
                if f.matches(it):
                    emitted += 1
                    yield it
                    if progress:
                        progress(emitted)
                    if f.max_items and emitted >= f.max_items:
                        break
        finally:
            # B16: the consumer stopped — an exception upstream, a break, or the
            # generator being closed (GeneratorExit). Tell the worker to stop
            # between dialogs and join, so the telethon client disconnects
            # promptly instead of walking every dialog into a queue nobody reads.
            stop.set()
            worker.join(timeout=5)

    # -- deletion -------------------------------------------------------------------
    async def _delete(self, client, item: Item) -> None:
        tag = item.extra.get("tag", "")
        chat_id = item.extra.get("chat_id", "")
        msg_id = int(item.id.rsplit(":", 1)[1])
        entity = None
        async for d in client.iter_dialogs():
            if str(d.id) == chat_id and _tag(d.input_entity) == tag:
                entity = d.entity
                break
        if entity is None:
            raise RuntimeError(f"chat {chat_id!r} no longer in your dialogs — message already gone")
        try:
            await client.delete_messages(entity, msg_id)
        except Exception as e:  # noqa: BLE001 — e.g. "not enough permissions" in some groups
            name = (type(e).__name__ + str(e)).lower()
            if "notfound" in name or "not found" in name:
                return
            raise

    def delete_item(self, item: Item) -> None:
        async def go():
            client = self._make_client()
            try:
                await self._start(client)
                await self._delete(client, item)
            finally:
                await client.disconnect()
        self._run(go())

    def delete_batch(self, items: list[Item]) -> list[bool]:
        """One connection for the whole batch (reconnecting per message is slow)."""
        out: list[bool] = []

        async def go():
            client = self._make_client()
            try:
                await self._start(client)
                # resolve entities once, then delete through the same connection
                entities: dict[str, object] = {}
                async for d in client.iter_dialogs():
                    if d.id is not None:
                        entities[f"{_tag(d.input_entity)}{d.id}"] = d.entity
                for it in items:
                    try:
                        tag = it.extra.get("tag", "")
                        chat_id = it.extra.get("chat_id", "")
                        msg_id = int(it.id.rsplit(":", 1)[1])
                        entity = entities.get(f"{tag}{chat_id}")
                        if entity is None:
                            raise RuntimeError(f"chat {chat_id!r} not in dialogs")
                        await client.delete_messages(entity, msg_id)
                        out.append(True)
                    except Exception:  # noqa: BLE001
                        out.append(False)
                    if len(items) > 1:
                        await asyncio.sleep(self.delete_delay)
            finally:
                await client.disconnect()

        self._run(go())
        return out

    # -- edit (anonymize in place) -------------------------------------------------
    supports_edit = True

    async def _edit(self, client, item: Item, text: str) -> None:
        tag = item.extra.get("tag", "")
        chat_id = item.extra.get("chat_id", "")
        msg_id = int(item.id.rsplit(":", 1)[1])
        entity = None
        async for d in client.iter_dialogs():
            if str(d.id) == chat_id and _tag(d.input_entity) == tag:
                entity = d.entity
                break
        if entity is None:
            raise RuntimeError(f"chat {chat_id!r} no longer in your dialogs — message already gone")
        try:
            await client.edit_message(entity, msg_id, text)
        except Exception as e:  # noqa: BLE001
            name = (type(e).__name__ + str(e)).lower()
            if "notfound" in name or "not found" in name:
                return
            raise

    def edit_item(self, item: Item, text: str) -> None:
        async def go():
            client = self._make_client()
            try:
                await self._start(client)
                await self._edit(client, item, text)
            finally:
                await client.disconnect()
        self._run(go())

    def edit_batch(self, items: list[Item], text: str) -> list[bool]:
        """One connection for the whole batch (reconnecting per message is slow)."""
        out: list[bool] = []

        async def go():
            client = self._make_client()
            try:
                await self._start(client)
                entities: dict[str, object] = {}
                async for d in client.iter_dialogs():
                    if d.id is not None:
                        entities[f"{_tag(d.input_entity)}{d.id}"] = d.entity
                for it in items:
                    try:
                        key = f"{it.extra.get('tag', '')}{it.extra.get('chat_id', '')}"
                        entity = entities.get(key)
                        if entity is None:
                            raise RuntimeError("chat not in dialogs")
                        await client.edit_message(entity, int(it.id.rsplit(":", 1)[1]), text)
                        out.append(True)
                    except Exception:  # noqa: BLE001
                        out.append(False)
                    if len(items) > 1:
                        await asyncio.sleep(self.delete_delay)
            finally:
                await client.disconnect()

        self._run(go())
        return out
