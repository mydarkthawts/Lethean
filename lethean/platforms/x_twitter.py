"""X / Twitter connector.

Uses X's *private web* GraphQL API with your browser session cookies
(auth_token + ct0): your login talks straight to x.com, exactly as the
logged-in website does — no official API subscription needed.

Query IDs (persisted-query hashes) rotate whenever X ships a new web build;
when one goes stale the API returns 404. Run `tools/refresh_x_query_ids.py`
to re-extract them from the live bundle — or just let the built-in REST v1.1
fallback take over automatically.
"""
from __future__ import annotations

import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path

import httpx

from ..browser import user_agent  # shared browser identity for outbound requests
from ..filters import Filter
from .base import Connector, Item

# Public web bearer token (lives in X's JS bundle; rarely changes).
BEARER = (
    "Bearer AAAAAAAAAAAAAAAAAAAAANRILgAAAAAAnNwIzUejRCOuH5E6I8xnZz4puTs"
    "%3D1Zv7ttfk8LF81IUq16cHjhLTvJu4FA33AGWWjCpTnA"
)

# Bootstrapped from the live client-web bundle (2026-07). Refresh via tools/.
DEFAULT_QIDS = {
    "UserTweets": "6r5OLCC_wFH4CpRyXKuAmQ",
    "UserByScreenName": "2qvSHpkWTMS9i0zJAwDNiA",
    "DeleteTweet": "nxpZCY2K-I6QoFHAHeojFQ",
    "DeleteRetweet": "ZyZigVsNiFO6v1dEks1eWg",
}

FEATURES = {
    "rweb_video_screen_enabled": False,
    "profile_label_improvements_pcf_label_in_post_enabled": True,
    "rweb_tipjar_consumption_enabled": True,
    "verified_phone_label_enabled": False,
    "creator_subscriptions_tweet_preview_api_enabled": True,
    "responsive_web_graphql_timeline_navigation_enabled": True,
    "responsive_web_graphql_skip_user_profile_image_extensions_enabled": False,
    "premium_content_api_read_enabled": False,
    "communities_web_enable_tweet_community_results_fetch": True,
    "c9s_tweet_anatomy_moderator_badge_enabled": True,
    "articles_preview_enabled": True,
    "responsive_web_graphql_exclude_directive_enabled": True,
    "blue_business_profile_image_shape_enabled": True,
    "freedom_of_speech_not_reach_confidence_enabled": True,
    "standardized_nudges_misinfo": True,
}

def _qids_file() -> Path:
    d = Path(os.environ.get("LTHEAN_DATA_DIR") or "lethean-data")
    return d / "x_query_ids.json"


def _parse_tweet_ts(s: str) -> datetime:
    """'Wed Oct 10 20:19:24 +0000 2018' → aware UTC datetime."""
    return datetime.strptime(s, "%a %b %d %H:%M:%S %z %Y").astimezone(timezone.utc)


class XConnector(Connector):
    name = "x"
    display_name = "Twitter/X"
    kinds = ["post", "like", "message"]  # retweets/reposts are posts too (flagged in extra)
    login_hint = (
        "Click Connect and log in as usual in the window that opens \u2014 auth_token, ct0 and twid are picked up from the session automatically. Advanced fallback: paste the cookies manually."
    )
    auth_fields = [
        ("auth_token", "auth_token cookie"),
        ("ct0", "ct0 cookie"),
        ("twid", "twid cookie (optional)"),
    ]
    door = {"url": "https://x.com/login", "mode": "cookies_named", "pairs": [["auth_token", "auth_token"], ["ct0", "ct0"], ["twid", "twid"]]}
    delete_delay = 0.6

    # -- setup -----------------------------------------------------------------
    def _qids(self) -> dict:
        qids = dict(DEFAULT_QIDS)
        try:
            qf = _qids_file()
            if qf.exists():
                qids.update(json.loads(qf.read_text()))
        except Exception:  # noqa: BLE001
            pass
        return qids

    def client(self) -> httpx.Client:
        cfg = self.config()
        tok = cfg.get("auth_token", "")
        if not tok:
            raise RuntimeError("No auth_token configured")
        cookies = {"auth_token": tok}
        if cfg.get("ct0"):
            cookies["ct0"] = cfg["ct0"]
        if cfg.get("twid"):
            cookies["twid"] = cfg["twid"]
        headers = {
            "Authorization": BEARER,
            "Content-Type": "application/json",
            "X-Twitter-Active-Tweet": "",
            "x-twitter-auth-type": "OAuth2Session",
            "User-Agent": user_agent(),
        }
        return httpx.Client(base_url="https://x.com", cookies=cookies, headers=headers, timeout=30)

    def _rest_client(self) -> httpx.Client:
        cfg = self.config()
        tok = cfg.get("auth_token", "")
        if not tok:
            raise RuntimeError("No auth_token configured")
        return httpx.Client(
            base_url="https://api.twitter.com/1.1",
            cookies={"auth_token": tok, "ct0": cfg.get("ct0", ""), "twid": cfg.get("twid", "")},
            headers={"User-Agent": "Web TweetDeck 2.15"},
            timeout=30,
        )

    def _dm_client(self) -> httpx.Client:
        """Client for the legacy /1/dm_conversations endpoints (cookies + public bearer)."""
        cfg = self.config()
        tok = cfg.get("auth_token", "")
        if not tok:
            raise RuntimeError("No auth_token configured")
        return httpx.Client(
            base_url="https://api.twitter.com",
            cookies={"auth_token": tok, "ct0": cfg.get("ct0", ""), "twid": cfg.get("twid", "")},
            headers={"Authorization": BEARER, "User-Agent": user_agent()},
            timeout=30,
        )

    # -- identity -----------------------------------------------------------------
    def _identity(self) -> tuple[str, str]:
        """Return (rest_id, screen_name)."""
        cfg = self.config()
        qids = self._qids()
        with self.client() as c:
            r = c.get(
                f"/i/api/graphql/{qids['UserByScreenName']}/UserByScreenName",
                params={"variables": json.dumps({"screen_name": cfg.get("screen_name", ""), "withSafetyModeUserFields": True})},
            )
            if r.status_code == 200:
                data = r.json().get("data", {}).get("user", {})
                result = data.get("result", {})
                user = result.get("legacy", {})
                if user.get("id_str"):
                    return user["id_str"], user.get("screen_name", "")
        # fall back to the REST 1.1 verify endpoint, which needs no query id
        with self._rest_client() as c:
            r = c.get("/account/verify_credentials.json")
            if r.status_code == 200:
                u = r.json()
                return str(u["id_str"]), u.get("screen_name", "")
        raise RuntimeError("Could not resolve your X account — check the cookies")

    # -- status -------------------------------------------------------------------
    def status(self) -> dict:
        if not self.config().get("auth_token"):
            return {"authenticated": False, "who": "", "detail": "No auth_token set"}
        try:
            rest_id, screen = self._identity()
            return {"authenticated": True, "who": f"@{screen}", "detail": f"rest id {rest_id}"}
        except Exception as e:  # noqa: BLE001
            return {"authenticated": False, "who": "", "detail": str(e)[:200]}

    # -- graphql helpers ------------------------------------------------------------
    def _graphql_get(self, c: httpx.Client, qid: str, name: str, variables: dict) -> dict:
        r = c.get(
            f"/i/api/graphql/{qid}/{name}",
            params={"variables": json.dumps(variables), "features": json.dumps(FEATURES)},
        )
        if r.status_code == 404:
            raise RuntimeError(f"query id stale ({name})")
        r.raise_for_status()
        return r.json()

    def _graphql_post(self, c: httpx.Client, qid: str, name: str, variables: dict) -> None:
        r = c.post(
            f"/i/api/graphql/{qid}/{name}",
            params={"variables": json.dumps(variables), "features": json.dumps(FEATURES)},
        )
        if r.status_code == 404:
            raise RuntimeError(f"query id stale ({name})")
        r.raise_for_status()

    # -- tweet extraction -------------------------------------------------------------
    @staticmethod
    def _find_entries(data: dict) -> list[dict]:
        """Locate the timeline entry list inside a UserTweets response."""
        try:
            instr = data["data"]["user"]["result"]["timeline"]
            v2 = instr.get("v2") or {}
            return v2.get("instructions") or []
        except (KeyError, TypeError):
            return []

    @staticmethod
    def _extract_tweets(entry: dict) -> list[dict]:
        """Pull tweet objects out of one timeline instruction."""
        tweets = []
        entries = entry.get("entries") or []
        for e in entries:
            content = e.get("content", {})
            item_content = content.get("itemContent", {})
            tw = item_content.get("tweet_results", {}).get("result", {})
            if not tw:
                continue
            legacy = tw.get("legacy", {})
            if not legacy:
                continue
            is_rt = (
                tw.get("__typename") == "TweetWithVisibilityResults"
                or "retweeted_status" in legacy
                or (legacy.get("retweet_count_source") == "from_retweet")
            )
            text = legacy.get("full_text", "")
            if is_rt:
                rt_legacy = legacy.get("retweeted_status_result", {}).get("result", {}).get("legacy", {})
                if rt_legacy:
                    text = f"RT @{(rt_legacy.get('user_id_str') or '')}: {rt_legacy.get('full_text', '')}"
            media = (legacy.get("extended_entities") or {}).get("media") \
                or (legacy.get("entities") or {}).get("media") or []
            media_urls = [x["media_url_https"] for x in media if x.get("media_url_https")]
            tweets.append(
                {
                    "id": legacy.get("id_str", ""),
                    "text": text,
                    "created_at": legacy.get("created_at", ""),
                    "is_rt": is_rt,
                    "has_media": bool(media_urls),
                    "media_urls": media_urls,
                }
            )
        return tweets

    # -- enumeration ---------------------------------------------------------------------
    def list_items(self, f: Filter, progress=None):
        wanted = f.types or {"post", "like", "message"}
        if "post" in wanted:
            yield from self._list_posts(f, progress)
        if "like" in wanted:
            yield from self._list_likes(f, progress)
        if "message" in wanted:
            yield from self._list_dms(f, progress)

    def _list_posts(self, f: Filter, progress=None):
        rest_id, screen = self._identity()
        qids = self._qids()
        emitted = 0
        cursor = None
        ts = None  # last tweet timestamp on the current page (can_stop input)
        try:
            with self.client() as c:
                while True:
                    variables = {
                        "userId": rest_id,
                        "count": 20,
                        "includePromotedContent": False,
                        "withQuickPromoteEligibilityTweetFields": False,
                        "withVoice": False,
                        "withV2Timeline": True,
                    }
                    if cursor:
                        variables["cursor"] = cursor
                    data = self._graphql_get(c, qids["UserTweets"], "UserTweets", variables)
                    instructions = self._find_entries(data)
                    batch = 0
                    for entry in instructions:
                        for t in self._extract_tweets(entry):
                            if not t["id"] or not t["created_at"]:
                                continue
                            ts = _parse_tweet_ts(t["created_at"])
                            item = Item(
                                id=t["id"],
                                platform=self.name,
                                kind="post",
                                text=t["text"][:1000],
                                created_at=ts,
                                url=f"https://x.com/{screen or 'i'}/status/{t['id']}",
                                extra={"rest_id": rest_id, "is_retweet": t["is_rt"], "has_media": t["has_media"],
                                   **({"media_urls": t["media_urls"]} if t.get("media_urls") else {})}
                            )
                            if f.matches(item):
                                emitted += 1
                                yield item
                                if progress:
                                    progress(emitted)
                                if f.max_items and emitted >= f.max_items:
                                    return
                            batch += 1
                        if f.can_stop(ts):
                            return
                    ts = None  # reset per page: an entry with no tweets must not stop the walk
                    next_cursor = None
                    for entry in instructions:
                        # Read the field from the parsed dict — regexing over
                        # json.dumps(entry) would need compact separators, and
                        # dumps' default ": " spacing made it never match (the
                        # walk silently stopped after page one).
                        if entry.get("direction") == "Backward" and entry.get("cursorValue"):
                            next_cursor = entry["cursorValue"]
                    if not next_cursor or batch == 0:
                        break
                    cursor = next_cursor
                    time.sleep(0.5)
        except RuntimeError as e:
            if "stale" not in str(e):
                raise
            # query ids rotated — fall back to REST v1.1 (no query ids needed).
            # yield from: _list_via_rest is a generator, calling it bare would
            # build the generator and never iterate it (tweets silently lost).
            yield from self._list_via_rest(f, rest_id, progress, emitted)

    def _list_via_rest(self, f: Filter, rest_id: str, progress, start_emitted: int):
        """REST 1.1 fallback: statuses/user_timeline.json (200-tweet cap per page)."""
        screen = self.config().get("screen_name", "")
        emitted = start_emitted
        max_id = None
        with self._rest_client() as c:
            while True:
                params = {"user_id": rest_id, "count": 200, "tweet_mode": "extended", "include_rts": "true"}
                if max_id:
                    params["max_id"] = max_id
                r = c.get("/statuses/user_timeline.json", params=params)
                r.raise_for_status()
                tweets = r.json()
                if not isinstance(tweets, list) or not tweets:
                    break
                for t in tweets:
                    ts = _parse_tweet_ts(t["created_at"])
                    text = t.get("full_text") or t.get("text", "")
                    if t.get("retweet"):
                        rt_user = (t.get("retweeted_status", {}).get("user") or {}).get("screen_name", "")
                        text = f"RT @{rt_user}: {t.get('retweeted_status', {}).get('full_text', '')}"
                    item = Item(
                        id=str(t["id_str"]),
                        platform=self.name,
                        kind="post",
                        text=text[:1000],
                        created_at=ts,
                        url=f"https://x.com/{screen or 'i'}/status/{t['id_str']}",
                        extra={"rest_id": rest_id, "is_retweet": bool(t.get("retweet")),
                               "has_media": bool((t.get("entities") or {}).get("media"))},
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
                max_id = str(tweets[-1]["id"])
                time.sleep(0.5)

    def _list_likes(self, f: Filter, progress=None):
        """Tweets you liked — REST 1.1 favorites (no query ids, very stable)."""
        screen = self.config().get("screen_name", "")
        emitted, max_id = 0, None
        with self._rest_client() as c:
            while True:
                params = {"count": 200, "tweet_mode": "extended"}
                if max_id:
                    params["max_id"] = max_id
                r = c.get("/favorites.json", params=params)
                r.raise_for_status()
                tweets = r.json()
                if not isinstance(tweets, list) or not tweets:
                    break
                for t in tweets:
                    ts = _parse_tweet_ts(t["created_at"])
                    item = Item(
                        id=str(t["id_str"]),
                        platform=self.name,
                        kind="like",
                        text=(t.get("full_text") or "")[:1000],
                        created_at=ts,
                        url=f"https://x.com/{screen or 'i'}/status/{t['id_str']}",
                        extra={"liked_tweet_id": str(t["id_str"])},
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
                max_id = str(tweets[-1]["id"])
                time.sleep(0.5)

    def _list_dms(self, f: Filter, progress=None):
        """Direct messages — legacy /1/dm_conversations (conversations, then full history)."""
        rest_id, _ = self._identity()
        emitted = 0
        conv_max_id = None
        with self._dm_client() as c:
            while True:
                params = {"count": 50}
                if conv_max_id:
                    params["max_id"] = conv_max_id
                r = c.get("/1/dm_conversations", params=params)
                if r.status_code != 200:
                    raise RuntimeError(f"dm_conversations HTTP {r.status_code}: {r.text[:160]}")
                data = r.json()
                convs = data.get("conversations") or []
                if not convs:
                    break
                for cv in convs:
                    cid = str(cv.get("id", ""))
                    other = cv.get("participants") or []
                    peer = next((p.get("screen_name", "?") for p in other
                                 if str(p.get("user_id")) != rest_id), "?")
                    # newest events come first; page the conversation history oldest-first stop
                    hist_max_id = None
                    while True:
                        hp = {}
                        if hist_max_id:
                            hp["max_id"] = hist_max_id
                        hr = c.get(f"/1/dm_conversations/{cid}", params=hp)
                        if hr.status_code != 200:
                            break
                        hdata = hr.json()
                        events = hdata.get("events") or []
                        oldest_ts = None
                        for ev in events:
                            etype = ev.get("type", "")
                            if etype not in ("message", "media", "share"):
                                continue
                            ts_raw = ev.get("created_at", "")
                            try:
                                ts = datetime.fromisoformat(ts_raw.replace("Z", "+00:00"))
                            except ValueError:
                                continue
                            oldest_ts = ts
                            text = (ev.get("text") or "").strip() or f"[{etype} message]"
                            item = Item(
                                id=f"{cid}:{ev.get('id', '')}",
                                platform=self.name,
                                kind="message",
                                text=text[:1000],
                                created_at=ts,
                                url=f"https://x.com/messages/{cid}",
                                extra={"conversation_id": cid, "event_id": str(ev.get("id", "")),
                                       "peer": peer},
                            )
                            if f.matches(item):
                                emitted += 1
                                yield item
                                if progress:
                                    progress(emitted)
                                if f.max_items and emitted >= f.max_items:
                                    return
                        if oldest_ts is None or f.can_stop(oldest_ts):
                            break
                        # events come newest-first; page backwards with the oldest id seen
                        if not events:
                            break
                        hist_max_id = str(events[-1].get("id", ""))
                        time.sleep(0.4)
                    if f.max_items and emitted >= (f.max_items or 0):
                        return
                conv_max_id = data.get("next_max_id")
                if not conv_max_id:
                    break
                time.sleep(0.5)

    # -- deletion ---------------------------------------------------------------------------
    def delete_item(self, item: Item) -> None:
        if item.kind == "like":
            with self._rest_client() as c:
                r = c.post(f"/favorites/destroy/{item.extra.get('liked_tweet_id', item.id)}.json")
                if r.status_code in (200, 404):
                    return
                raise RuntimeError(f"HTTP {r.status_code}: {r.text[:160]}")
        if item.kind == "message":
            cid = item.extra.get("conversation_id", "")
            eid = item.extra.get("event_id", "")
            with self._dm_client() as c:
                r = c.delete(f"/1/dm_conversations/{cid}/events/{eid}")
                if r.status_code in (200, 404):
                    return
                raise RuntimeError(f"HTTP {r.status_code}: {r.text[:160]}")
        qids = self._qids()
        with self.client() as c:
            if item.extra.get("is_retweet"):
                name, qid = "UnretweetTweet", qids.get("DeleteRetweet") or qids["DeleteTweet"]
            else:
                name, qid = "DeleteTweet", qids["DeleteTweet"]
            try:
                self._graphql_post(c, qid, name, {"tweetID": item.id})
            except RuntimeError as e:
                if "stale" not in str(e):
                    raise
                # REST fallback: destroy/:id
                with self._rest_client() as rc:
                    r = rc.post(f"/statuses/destroy/{item.id}.json")
                    if r.status_code != 200:
                        raise RuntimeError(f"HTTP {r.status_code}: {r.text[:160]}")

    # -- edit (anonymize in place) -------------------------------------------------
    supports_edit = True
    edit_kinds = ["post"]

    def can_edit(self, item: Item) -> bool:
        if not super().can_edit(item):
            return False
        ex = item.extra or {}
        # retweets have no body of their own; media tweets are fiddly via the legacy endpoint
        return not ex.get("is_retweet") and not ex.get("has_media")

    def edit_item(self, item: Item, text: str) -> None:
        with self._rest_client() as c:
            r = c.post("/statuses/update.json", data={"id": item.id, "status": text})
            if r.status_code == 200:
                return
            try:
                msg = (r.json().get("errors") or [{}])[0].get("message", "")
            except Exception:  # noqa: BLE001
                msg = r.text[:160]
            raise RuntimeError(f"edit failed: HTTP {r.status_code} {msg}"[:200])
