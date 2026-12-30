"""Microsoft Teams connector.

Official Microsoft Graph API with your own free Azure app registration
(portal.azure.com → App registrations → New: 'Mobile & desktop', paste the
client id here; no redirect needed — we use the device-code flow, so no
callback URL to whitelist). Click 'Device login' in the Connect dialog, sign
in at microsoft.com/devicelogin with the code shown, and the token is picked
up automatically (refreshed from the stored refresh token afterwards).

Enumerates your messages in 1:1 / group chats and in team channels; deletes
them outright.
"""
from __future__ import annotations

import re
import time
from datetime import datetime, timezone
from urllib.parse import parse_qs, urlparse

import httpx

from ..browser import user_agent
from ..filters import Filter
from .base import Connector, Item

AAD = "https://login.microsoftonline.com/common/oauth2/v2.0"
GRAPH = "https://graph.microsoft.com/v1.0"
SCOPES = ["openid", "offline_access", "Chat.Read", "Channel.ReadBasic.All",
          "Message.Send", "Message.Delete"]
UA = user_agent()
_TAG_RE = re.compile(r"<[^>]+>")  # Teams message bodies arrive as HTML


class TeamsConnector(Connector):
    name = "teams"
    display_name = "Microsoft Teams"
    kinds = ["chat_message", "channel_message"]
    delete_delay = 0.3
    login_hint = (
        "Create a free app at portal.azure.com → App registrations → New registration (any name, 'Mobile & desktop'), "
        "then paste its Application (client) id here and click Connect — no redirect URI needed. Then press "
        "'Device login', open the URL it shows in your browser, sign in with your Microsoft 365 / work account and "
        "enter the code. If your org blocks personal apps, ask IT to allow delegated permissions: Chat.Read, "
        "Channel.ReadBasic.All, Message.Delete."
    )
    auth_fields = [("client_id", "Azure app Application (client) id")]

    # -- device-code flow -----------------------------------------------------------
    def start_device_flow(self) -> dict:
        cfg = self.config()
        if not cfg.get("client_id"):
            raise RuntimeError("paste the Azure app client id first and Connect")
        r = httpx.post(f"{AAD}/devicecode", data={
            "client_id": cfg["client_id"],
            "scope": " ".join(SCOPES),
        }, headers={"User-Agent": UA}, timeout=30)
        r.raise_for_status()
        d = r.json()
        if "user_code" not in d:
            raise RuntimeError(f"device-code failed: {d.get('error_description') or d.get('error')}")
        cfg.update({"device_code": d["device_code"], "poll_interval": int(d.get("interval", 5)),
                    "expires_in": int(time.time()) + int(d.get("expires_in", 900))})
        self.save_config(cfg)
        return {"url": d["verification_uri"], "user_code": d["user_code"]}

    def poll_device_flow(self) -> dict:
        cfg = self.config()
        dc = (cfg.get("device_code") or "").strip()
        if not dc:
            return {"status": "none", "detail": "start a device flow first"}
        if int(cfg.get("expires_in") or 0) < time.time():
            cfg.pop("device_code", None)
            self.save_config(cfg)
            return {"status": "expired", "detail": "code expired — try again"}
        r = httpx.post(f"{AAD}/token", data={
            "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
            "client_id": cfg["client_id"],
            "device_code": dc,
        }, headers={"User-Agent": UA}, timeout=30)
        d = r.json()
        if r.status_code == 200 and d.get("access_token"):
            self._store_tokens(d)
            return {"status": "ok", "detail": ""}
        err = d.get("error", "")
        if err == "authorization_pending":
            return {"status": "pending", "detail": "waiting for you to sign in…"}
        if err == "slow_down":
            cfg["poll_interval"] = int(cfg.get("poll_interval", 5)) + 1
            self.save_config(cfg)
            return {"status": "pending", "detail": "waiting…"}
        return {"status": "error", "detail": d.get("error_description") or err or str(d)[:200]}

    def _store_tokens(self, d: dict) -> None:
        cfg = self.config()
        cfg.update({"access_token": d["access_token"],
                    "refresh_token": d.get("refresh_token", ""),
                    "token_expires": int(time.time()) + int(d.get("expires_in", 3600))})
        cfg.pop("device_code", None)
        self.save_config(cfg)

    # -- config helpers -----------------------------------------------------------
    def _headers(self) -> dict:
        cfg = self.config()
        tok = (cfg.get("access_token") or "").strip()
        if not tok:
            raise RuntimeError("not signed in yet — use 'Device login' in the Connect dialog")
        if int(cfg.get("token_expires") or 0) < time.time() + 60 and cfg.get("refresh_token"):
            r = httpx.post(f"{AAD}/token", data={
                "grant_type": "refresh_token",
                "client_id": cfg["client_id"],
                "refresh_token": cfg["refresh_token"],
                "scope": " ".join(SCOPES),
            }, headers={"User-Agent": UA}, timeout=30)
            if r.status_code == 200:
                self._store_tokens(r.json())
                tok = r.json()["access_token"]
            else:
                raise RuntimeError("Teams token refresh failed — run 'Device login' again")
        return {"Authorization": f"Bearer {tok}", "User-Agent": UA}

    @staticmethod
    def _plain(html: str) -> str:
        return re.sub(r"\s+", " ", _TAG_RE.sub(" ", html or "")).strip()

    # -- status ---------------------------------------------------------------------
    def status(self) -> dict:
        cfg = self.config()
        if not cfg.get("client_id"):
            return {"authenticated": False, "who": "", "detail": "No Azure app client id set"}
        if not cfg.get("access_token"):
            return {"authenticated": False, "who": "", "detail": "client id saved — press 'Device login' to sign in"}
        try:
            r = httpx.get(f"{GRAPH}/me", headers=self._headers(), timeout=30)
            if r.status_code == 401:
                return {"authenticated": False, "who": "", "detail": "token expired — run 'Device login' again"}
            r.raise_for_status()
            me = r.json()
            return {"authenticated": True, "who": me.get("displayName") or me.get("userPrincipalName", "?"), "detail": ""}
        except Exception as e:  # noqa: BLE001
            return {"authenticated": False, "who": "", "detail": str(e)[:200]}

    # -- enumeration ---------------------------------------------------------------
    def list_items(self, f: Filter, progress=None):
        emitted = 0
        c = httpx.Client(timeout=30)

        def emit(item: Item) -> tuple[bool, bool]:
            """(matched?, stop-scan?) — counts matches and paces progress."""
            nonlocal emitted
            if not f.matches(item):
                return False, False
            emitted += 1
            if progress:
                progress(emitted)
            return True, (f.max_items is not None and emitted >= f.max_items)

        try:
            # chats (1:1 + group) and their messages
            url, params = f"{GRAPH}/me/chats", {"$top": 200}
            while url:
                r = c.get(url, params=params, headers=self._headers())
                if r.status_code == 401:
                    raise RuntimeError("Teams token expired — run 'Device login' again")
                r.raise_for_status()
                d = r.json()
                for ch in d.get("value") or []:
                    chat_id, title = ch["id"], ch.get("topic") or ("direct chat" if ch.get("chatType") == "oneOnOne" else "group chat")
                    murl, mparams = f"{GRAPH}/chats/{chat_id}/messages", {"$top": 200}
                    stop_container = False  # can_stop ends this chat only — other chats may hold newer messages
                    while murl:
                        mr = c.get(murl, params=mparams, headers=self._headers())
                        mr.raise_for_status()
                        md = mr.json()
                        for m in md.get("value") or []:
                            ts = None
                            if m.get("createdDateTime"):
                                try:
                                    ts = datetime.fromisoformat(m["createdDateTime"].replace("Z", "+00:00"))
                                except ValueError:
                                    pass
                            body = self._plain((m.get("body") or {}).get("content", ""))
                            item = Item(
                                id=f"chat_message:{m['id']}",
                                platform=self.name,
                                kind="chat_message",
                                text=(f"[{title}] {body}").strip()[:1000],
                                created_at=ts or datetime.now(timezone.utc),
                                url="",
                                extra={"scope": "chat", "chat_id": chat_id, "message_id": m["id"]},
                            )
                            matched, stop = emit(item)
                            if matched:
                                yield item
                            if stop:
                                return
                            if ts and f.can_stop(ts):
                                stop_container = True
                                break
                        if stop_container:
                            break
                        nxt = md.get("@odata.nextLink")
                        murl, mparams = (nxt, {}) if nxt else (None, {})
                        time.sleep(0.15)
                url, params = None, {}
                nxt = d.get("@odata.nextLink")
                if nxt:
                    p = urlparse(nxt)
                    url = f"{p.scheme}://{p.netloc}{p.path}"
                    params = {k: v[0] for k, v in parse_qs(p.query).items()}
                time.sleep(0.2)

            # team channels and their messages (opt-out via config include_channels=0)
            if str(self.config().get("include_channels", "1")).lower() not in ("0", "false", "no"):
                url, params = f"{GRAPH}/me/teams", {"$top": 200}
                while url:
                    r = c.get(url, params=params, headers=self._headers())
                    if r.status_code in (403, 404):
                        break  # org doesn't expose teams to this app
                    r.raise_for_status()
                    d = r.json()
                    for t in d.get("value") or []:
                        curl, cparams = f"{GRAPH}/teams/{t['id']}/channels", {"$top": 200}
                        while curl:
                            cr = c.get(curl, params=cparams, headers=self._headers())
                            if cr.status_code in (403, 404):
                                break
                            cr.raise_for_status()
                            cd = cr.json()
                            for ch in cd.get("value") or []:
                                murl, mparams = (f"{GRAPH}/teams/{t['id']}/channels/{ch['id']}/messages", {"$top": 200})
                                stop_container = False  # can_stop ends this channel only
                                while murl:
                                    mr = c.get(murl, params=mparams, headers=self._headers())
                                    if mr.status_code in (403, 404):
                                        break
                                    mr.raise_for_status()
                                    md = mr.json()
                                    for m in md.get("value") or []:
                                        ts = None
                                        if m.get("createdDateTime"):
                                            try:
                                                ts = datetime.fromisoformat(m["createdDateTime"].replace("Z", "+00:00"))
                                            except ValueError:
                                                pass
                                        body = self._plain((m.get("body") or {}).get("content", ""))
                                        item = Item(
                                            id=f"channel_message:{m['id']}",
                                            platform=self.name,
                                            kind="channel_message",
                                            text=(f"[{t.get('displayName', '?')} / {ch.get('displayName', '?')}] {body}").strip()[:1000],
                                            created_at=ts or datetime.now(timezone.utc),
                                            url="",
                                            extra={"scope": "channel", "team_id": t["id"],
                                                   "channel_id": ch["id"], "message_id": m["id"]},
                                        )
                                        matched, stop = emit(item)
                                        if matched:
                                            yield item
                                        if stop:
                                            return
                                        if ts and f.can_stop(ts):
                                            stop_container = True
                                            break
                                    if stop_container:
                                        break
                                    nxt = md.get("@odata.nextLink")
                                    murl, mparams = (nxt, {}) if nxt else (None, {})
                                    time.sleep(0.15)
                            curl, cparams = None, {}
                            nxt = cd.get("@odata.nextLink")
                            if nxt:
                                p = urlparse(nxt)
                                curl = f"{p.scheme}://{p.netloc}{p.path}"
                                cparams = {k: v[0] for k, v in parse_qs(p.query).items()}
                    url, params = None, {}
                    nxt = d.get("@odata.nextLink")
                    if nxt:
                        p = urlparse(nxt)
                        url = f"{p.scheme}://{p.netloc}{p.path}"
                        params = {k: v[0] for k, v in parse_qs(p.query).items()}
                    time.sleep(0.2)
        finally:
            c.close()

    # -- deletion ------------------------------------------------------------------
    def delete_item(self, item: Item) -> None:
        ex = item.extra
        if ex.get("scope") == "channel":
            url = f"{GRAPH}/teams/{ex['team_id']}/channels/{ex['channel_id']}/messages/{ex['message_id']}"
        else:
            url = f"{GRAPH}/chats/{ex['chat_id']}/messages/{ex['message_id']}"
        r = httpx.delete(url, headers=self._headers(), timeout=30)
        if r.status_code in (200, 204):
            return
        if r.status_code == 404:
            return  # already gone
        raise RuntimeError(f"Teams delete failed ({r.status_code}): {r.text[:150]}")
