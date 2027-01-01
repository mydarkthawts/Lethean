"""LinkedIn connector — the internal *Voyager* API, driven by your browser session.

No developer app, no OAuth: paste the `li_at` + `JSESSIONID` cookies from a logged-in
linkedin.com session (DevTools → Application → Cookies). Same endpoints and
headers as the logged-in web app, so LinkedIn sees a
normal web client.

Caveats (inherited from Voyager being an internal API):
  * `li_at` expires every few weeks — re-paste when the status turns red.
  * LinkedIn is aggressive about non-browser TLS fingerprints; if your session gets
    killed right after connecting, keep this machine's usage modest (it's one person).
  * We enumerate your *posts* (the member share feed), your *DMs* (the Dash
    messenger GraphQL queries the web inbox uses) and your *follows*.
    DM deletion works at conversation granularity: deleting any message in a
    thread removes the whole thread (LinkedIn's own "unsend" is per-message,
    but there is no stable public per-message delete endpoint).
"""
from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from urllib.parse import quote

import httpx

from ..filters import Filter
from .base import Connector, Item

VOYAGER = "https://www.linkedin.com/voyager/api"
from ..browser import user_agent  # shared browser identity for outbound requests
UA = user_agent()

# Messenger GraphQL query ids (Dash messenger client, stable since the 2024
# web-inbox rewrite; refresh from a live network capture if they ever rotate).
QID_CONVERSATIONS = "voyagerMessagingDashMessengerConversations.7dc50d3efc3953190125aca9c05f0af6"
QID_MESSAGES = "voyagerMessagingDashMessengerMessages.7cde5843a127bbecc3de900d3894a74a"


def _restli(s: str) -> str:
    """Rest.li AsciiHex-encode a value for use inside `(k:v, ...)` record variables.

    Rest.li reserves `( ) , ' :` plus the escape char `%`; each becomes %XX
    (uppercase hex). Everything else passes through — the URL encoder then
    handles query-string safety on top.
    """
    reserved = set("()") | {",", "'", ":", "%"}
    out = []
    for ch in s:
        if ch in reserved:
            out.append("%" + format(ord(ch), "02X"))
        else:
            out.append(ch)
    return "".join(out)


class LinkedInConnector(Connector):
    name = "linkedin"
    display_name = "LinkedIn"
    kinds = ["post", "message", "follow"]
    delete_delay = 1.2
    login_hint = (
        "Click Connect and log in as usual in the window that opens \u2014 li_at and JSESSIONID are picked up from the session automatically. Advanced fallback: paste the two values manually."
    )
    auth_fields = [
        ("li_at", "li_at cookie"),
        ("jsessionid", "JSESSIONID cookie"),
    ]
    door = {"url": "https://www.linkedin.com/login", "mode": "cookies_named", "pairs": [["li_at", "li_at"], ["JSESSIONID", "jsessionid"]]}

    # -- client -----------------------------------------------------------------
    def _client(self) -> httpx.Client:
        cfg = self.config()
        li_at, jid = cfg.get("li_at", ""), cfg.get("jsessionid", "")
        if not li_at or not jid:
            raise RuntimeError("li_at + JSESSIONID not set")
        headers = {
            "User-Agent": UA,
            "Cookie": f'JSESSIONID="{jid}"; li_at={li_at}',
            "csrf-token": jid.replace('"', ""),
            "accept": "application/vnd.linkedin.normalized+json+2.1",
            "accept-language": "en-US,en;q=0.9",
            "x-li-lang": "en_US",
            "x-restli-protocol-version": "2.0.0",
            "x-li-track": json.dumps({
                "clientVersion": "1.13.36", "mpVersion": "1.13.36", "osName": "web",
                "timezoneOffset": -time.timezone // 60, "deviceFormFactor": "DESKTOP",
                "mpName": "voyager-web", "displayDensity": 2,
            }),
            "referer": "https://www.linkedin.com/feed/",
        }
        return httpx.Client(base_url=VOYAGER, headers=headers, timeout=30)

    def _get(self, c: httpx.Client, path: str, params: dict | None = None) -> dict:
        r = c.get(path, params=params)
        if r.status_code == 429:
            time.sleep(5)
            r = c.get(path, params=params)
        if r.status_code in (401, 403):
            raise RuntimeError("session expired — re-paste li_at/JSESSIONID")
        if r.status_code != 200:
            raise RuntimeError(f"HTTP {r.status_code}: {r.text[:160]}")
        ctype = r.headers.get("content-type", "")
        if "json" not in ctype:  # got bounced to an HTML login/challenge page
            raise RuntimeError("session expired (challenge page) — re-paste li_at/JSESSIONID")
        return r.json()

    def _me(self, c: httpx.Client) -> dict:
        data = self._get(c, "/me")
        if not data.get("entityUrn"):
            raise RuntimeError("could not resolve your profile (session expired?)")
        return data

    # -- graphql helpers ---------------------------------------------------------
    def _graphql_get(self, c: httpx.Client, variables: str, qid: str, qname: str) -> dict:
        """Voyager GraphQL *query* — Rest.li-encoded variables in the URL.

        Mutations are different (JSON body + action=execute); we only need
        queries for enumeration. The pegasus-client header is required or the
        endpoint answers 403/500.
        """
        url = f"/graphql?variables={variables}&queryId={qid}&queryName={qname}"
        r = c.get(url, headers={"x-li-graphql-pegasus-client": "true"})
        if r.status_code in (401, 403):
            raise RuntimeError("session expired — re-paste li_at/JSESSIONID")
        if r.status_code != 200:
            raise RuntimeError(f"HTTP {r.status_code}: {r.text[:160]}")
        ctype = r.headers.get("content-type", "")
        if "json" not in ctype:
            raise RuntimeError("session expired (challenge page) — re-paste li_at/JSESSIONID")
        data = r.json()
        # GraphQL errors ride inside a 200 as {"problems": [...]} or {"errors": [...]}
        for key in ("problems", "errors"):
            if data.get(key):
                first = data[key][0]
                msg = first.get("detail") or first.get("message") or str(first)[:160]
                raise RuntimeError(f"graphql {qname}: {msg}")
        return data

    # -- status -----------------------------------------------------------------
    def status(self) -> dict:
        cfg = self.config()
        if not cfg.get("li_at") or not cfg.get("jsessionid"):
            return {"authenticated": False, "who": "", "detail": "No cookies set"}
        try:
            with self._client() as c:
                me = self._me(c)
                who = f"{me.get('firstName', '')} {me.get('lastName', '')}".strip()
                return {"authenticated": True, "who": who, "detail": me.get("entityUrn", "")}
        except Exception as e:  # noqa: BLE001
            return {"authenticated": False, "who": "", "detail": str(e)[:200]}

    # -- enumeration ---------------------------------------------------------------
    def list_items(self, f: Filter, progress=None):
        wanted = f.types or {"post", "message", "follow"}
        if "post" in wanted:
            yield from self._list_posts(f, progress)
        if "message" in wanted:
            yield from self._list_dms(f, progress)
        if "follow" in wanted:
            yield from self._list_follows(f, progress)

    def _list_posts(self, f: Filter, progress=None):
        emitted = 0
        with self._client() as c:
            me = self._me(c)
            urn = me["entityUrn"]
            start = 0
            while True:
                data = self._get(c, "/identity/profileUpdatesV2", params={
                    "count": 50, "start": start, "q": "memberShareFeed",
                    "moduleKey": "member-shares:phone", "includeLongTermHistory": "true",
                    "profileUrn": urn,
                })
                elements = (data.get("data") or {}).get("elements") or []
                if not elements:
                    break
                for el in elements:
                    update = el.get("update") or {}
                    share_urn = update.get("entityUrn", "")
                    ct = update.get("creationTime")
                    if not share_urn.startswith("urn:li:share:") or not ct:
                        continue  # reposts / other update types
                    ts = datetime.fromtimestamp(int(ct) / 1000, tz=timezone.utc)
                    text = self._element_text(update)
                    item = Item(
                        id=share_urn,
                        platform=self.name,
                        kind="post",
                        text=text[:1000],
                        created_at=ts,
                        url=f"https://www.linkedin.com/posts/{share_urn.rsplit(':', 1)[-1]}",
                        extra={},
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
                nxt = ((data.get("data") or {}).get("paging") or {}).get("next") or {}
                start = nxt.get("start")
                if not start:
                    break
                time.sleep(1.0)

    def _list_dms(self, f: Filter, progress=None):
        """Direct messages — the same Dash messenger GraphQL queries the web inbox uses.

        Page conversations (PRIMARY_INBOX), then page each conversation's
        message history newest-first, cursoring on delivered timestamps.
        """
        emitted = 0
        with self._client() as c:
            me = self._me(c)
            mailbox = me["entityUrn"]
            if not mailbox.startswith("urn:li:fsd_profile:"):
                raise RuntimeError(f"unexpected profile URN shape: {mailbox[:60]}")
            enc_mailbox = _restli(mailbox)
            last_activity_before = None
            stop_all = False
            while not stop_all:
                variables = f"(mailboxUrn:{enc_mailbox},category:PRIMARY_INBOX,count:50"
                if last_activity_before:
                    variables += f",lastActivityBefore:{last_activity_before}"
                variables += ")"
                data = self._graphql_get(c, variables, QID_CONVERSATIONS, "MessengerConversationsByCategory")
                payload = (data.get("data") or {}).get("messengerConversationsByCategory") or {}
                convs = payload.get("elements") or []
                if not convs:
                    break
                page_oldest = None
                for cv in convs:
                    conv_urn = cv.get("entityUrn", "")
                    if not conv_urn.startswith("urn:li:msg_conversation:"):
                        continue
                    # who's on the other side?
                    peer = "?"
                    for part in cv.get("participants") or []:
                        mp = (part.get("messagingMember") or {}).get("miniProfile") or part.get("miniProfile") or {}
                        if mp.get("entityUrn") and mp.get("entityUrn") != mailbox:
                            peer = f"{mp.get('firstName','')} {mp.get('lastName','')}".strip() or "?"
                            break
                    conv_ts_raw = cv.get("lastActivity") or cv.get("createdAt")
                    if isinstance(conv_ts_raw, (int, float)):
                        page_oldest = min(page_oldest or conv_ts_raw, conv_ts_raw)
                    # page the conversation's messages, newest first
                    enc_conv = _restli(conv_urn)
                    delivered_before = None
                    past_bound = False
                    while True:
                        mvars = f"(conversationUrn:{enc_conv}"
                        if delivered_before:
                            mvars += f",deliveredBefore:{delivered_before}"
                        mvars += ")"
                        mdata = self._graphql_get(c, mvars, QID_MESSAGES, "MessengerMessagesByConversation")
                        mpayload = (mdata.get("data") or {}).get("messengerMessagesByConversation") or {}
                        msgs = mpayload.get("elements") or []
                        if not msgs:
                            break
                        batch_oldest = None
                        for m in msgs:
                            ts_raw = m.get("deliveredAt") or m.get("sentAt")
                            if not isinstance(ts_raw, (int, float)):
                                continue
                            text = m.get("body") or ""
                            if not text:
                                ab = m.get("attributedBody") or {}
                                text = ab.get("text") or ""
                            if not text:
                                text = "[media or system message]"
                            ts = datetime.fromtimestamp(int(ts_raw) / 1000, tz=timezone.utc)
                            batch_oldest = min(batch_oldest or ts_raw, ts_raw)
                            item = Item(
                                id=f"{conv_urn}:{m.get('entityUrn', '')}",
                                platform=self.name,
                                kind="message",
                                text=text[:1000],
                                created_at=ts,
                                url=f"https://www.linkedin.com/messaging/conversation/{conv_urn.rsplit(',', 1)[-1].rstrip(')')}",
                                extra={"conversation_urn": conv_urn, "peer": peer},
                            )
                            if f.matches(item):
                                emitted += 1
                                yield item
                                if progress:
                                    progress(emitted)
                                if f.max_items and emitted >= f.max_items:
                                    return
                        if batch_oldest is None:
                            break
                        if f.can_stop(datetime.fromtimestamp(int(batch_oldest)/1000, tz=timezone.utc)):
                            past_bound = True  # walked past the `since` bound; older items can't match
                            break
                        delivered_before = int(batch_oldest)
                        time.sleep(0.6)
                    if past_bound:
                        stop_all = True
                # cursor: paging.next when present, else the oldest conversation activity on the page
                nxt = ((payload.get("paging") or {}).get("next") or {})
                cursor = None
                for k in ("lastActivityBefore", "createdBefore"):
                    if isinstance(nxt.get(k), (int, float)):
                        cursor = int(nxt[k])
                        break
                if cursor is None:
                    cursor = page_oldest
                if not cursor:
                    break
                last_activity_before = cursor
                time.sleep(0.8)

    def _list_follows(self, f: Filter, progress=None):
        """People/pages you follow — GET /feed/follows?q=followedEntities.

        Follows carry no timestamp in the response; items are stamped with the
        scan time so date filters treat them as "found now".
        """
        emitted = 0
        start = 0
        with self._client() as c:
            while True:
                data = self._get(c, "/feed/follows", params={
                    "q": "followedEntities", "count": 50, "start": start,
                })
                elements = (data.get("data") or {}).get("elements") or []
                if not elements:
                    break
                for el in elements:
                    urn = el.get("entityUrn", "")
                    if not urn.startswith("urn:li:"):
                        continue
                    mp = el.get("miniProfile") or el.get("profile") or {}
                    name = f"{mp.get('firstName','')} {mp.get('lastName','')}".strip() \
                        or mp.get("publicIdentifier", "") or urn.rsplit(":", 1)[-1]
                    ts = datetime.now(timezone.utc)
                    item = Item(
                        id=urn,
                        platform=self.name,
                        kind="follow",
                        text=f"Following: {name}",
                        created_at=ts,
                        url=f"https://www.linkedin.com/in/{mp.get('publicIdentifier','')}" if mp.get("publicIdentifier") else "",
                        extra={"entity_urn": urn},
                    )
                    if f.matches(item):
                        emitted += 1
                        yield item
                        if progress:
                            progress(emitted)
                        if f.max_items and emitted >= f.max_items:
                            return
                nxt = ((data.get("data") or {}).get("paging") or {}).get("next") or {}
                start = nxt.get("start")
                if not start:
                    break
                time.sleep(1.0)

    @staticmethod
    def _element_text(update: dict) -> str:
        su = update.get("shareUpdate") or {}
        content = su.get("content") or {}
        c2 = content.get("commentaryV2") or {}
        if isinstance(c2, dict) and c2.get("text"):
            return c2["text"]
        sc = content.get("shareCommentary")
        if isinstance(sc, str) and sc:
            return sc
        # reposts carry their own commentary sometimes
        rs = update.get("repostShare") or {}
        rc = (rs.get("content") or {}).get("commentaryV2") or {}
        if isinstance(rc, dict) and rc.get("text"):
            return f"Repost: {rc['text']}"
        return ""

    # -- deletion -------------------------------------------------------------------
    def delete_item(self, item: Item) -> None:
        with self._client() as c:
            if item.kind == "message":
                # Conversation-granularity delete (see module docstring).
                conv = item.extra.get("conversation_urn", "")
                r = c.delete(f"/messaging/conversations/{quote(conv, safe='')}")
                if r.status_code in (200, 204, 404):
                    return
                raise RuntimeError(f"HTTP {r.status_code}: {r.text[:160]}")
            if item.kind == "follow":
                urn = item.extra.get("entity_urn", item.id)
                r = c.post(
                    "/feed/follows?action=unfollowByEntityUrn",
                    json={"entityUrn": urn},
                    headers={"content-type": "application/json"},
                )
                if r.status_code in (200, 204, 404):
                    return
                raise RuntimeError(f"HTTP {r.status_code}: {r.text[:160]}")
            r = c.delete(f"/contentcreation/normShares/{quote(item.id, safe='')}")
            if r.status_code in (200, 204):
                return
            if r.status_code == 404:
                return  # already gone
            raise RuntimeError(f"HTTP {r.status_code}: {r.text[:160]}")