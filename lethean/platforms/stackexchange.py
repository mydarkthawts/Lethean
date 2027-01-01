"""Stack Exchange connector — official API, any site (stackoverflow.com, superuser, …).

Setup:
  * Optional but recommended: an API key at stackexchange.com/oauth/apps raises the
    anonymous quota from 300 to 10,000 calls/day.
  * To delete (not just preview), create a free app there and note its client id,
    paste it below, then click Authorize — the consent page redirects back to this
    server with your token (scopes: delete questions/answers/comments).

We enumerate what *you* authored per configured site:
  /users/{id}/questions, /users/{id}/answers, /users/{id}/comments
with SE's own fromdate/todate filtering. The `!)2jQhK` response filter pulls the
actual answer/comment bodies so keyword filters match your text, not just titles.
"""
from __future__ import annotations

import time
from datetime import datetime, timezone
from urllib.parse import urlencode

import httpx

from ..filters import Filter
from .base import Connector, Item, redirect_uri

API = "https://api.stackexchange.com/2.3"
from ..browser import user_agent  # shared browser identity for outbound requests
UA = user_agent()
# Response filter that adds post bodies (+ question title for answers).
# Leading '!' marks a custom filter; verified against the live API.
BODY_FILTER = "!)2jQhK"
SCOPES = ["delete_questions", "delete_answers", "delete_comments",
          "edit_questions", "edit_answers", "edit_comments"]
STREAMS = {
    "question": ("questions", False),   # stream path, needs body filter?
    "answer": ("answers", True),
    "comment": ("comments", True),
}


class StackExchangeConnector(Connector):
    name = "stackexchange"
    display_name = "Stack Exchange"
    kinds = ["question", "answer", "comment"]
    delete_delay = 0.5
    login_hint = (
        "Create a free app at stackexchange.com → Apps (OAuth) — the page shows both a client id and an API key; "
        "paste both here, click Connect, then Authorize to sign in. The API key is REQUIRED whenever the OAuth "
        "token is used (SE rejects token-without-key), and it raises the daily quota from 300 to 10,000 requests."
    )
    auth_fields = [
        ("client_id", "OAuth app client id (for deletion)"),
        ("api_key", "API key (optional — 10k daily quota)"),
        ("sites", "Sites, comma-separated (default: stackoverflow)"),
    ]

    # -- config helpers -----------------------------------------------------------
    def _sites(self) -> list[str]:
        raw = (self.config().get("sites") or "stackoverflow").strip() or "stackoverflow"
        return [s.strip() for s in raw.split(",") if s.strip()]

    def _params(self, extra: dict | None = None) -> dict:
        cfg = self.config()
        p = {}
        # SE rejects an access_token unless the app's `key` travels with it.
        if cfg.get("api_key"):
            p["key"] = cfg["api_key"]
            if cfg.get("access_token"):
                p["access_token"] = cfg["access_token"]
        p.update(extra or {})
        return {k: v for k, v in p.items() if v}

    def _require_token(self):
        cfg = self.config()
        if not cfg.get("access_token"):
            raise RuntimeError("not authorized yet — click Authorize first")
        if not cfg.get("api_key"):
            raise RuntimeError(
                "paste your app's API key too (SE requires `key` whenever the OAuth token is used)"
            )

    # -- oauth ---------------------------------------------------------------------
    def auth_url(self, state: str) -> str:
        cfg = self.config()
        params = {
            "client_id": cfg["client_id"],
            "scope": " ".join(SCOPES),
            "signed_in": "true",
            "redirect_to": redirect_uri(f"/auth/{self.name}"),
        }
        return f"https://api.stackexchange.com/oauth/dialog?{urlencode(params)}"

    def handle_callback(self, params: dict) -> dict:
        tok = (params.get("access_token") or "").strip()
        user_id = (params.get("user_id") or "").strip()
        if not tok or not user_id:
            raise RuntimeError(f"callback had no token/user_id (got: {sorted(params)}) — try again"
                               + (f": {params.get('error') or params.get('message','')}" if params.get("error") else ""))
        cfg = self.config()
        cfg.update({"access_token": tok, "user_id": user_id,
                    "token_expires": params.get("expiration", "")})
        self.save_config(cfg)
        return self.status()

    # -- status ---------------------------------------------------------------------
    def status(self) -> dict:
        cfg = self.config()
        user_id = (cfg.get("user_id") or "").strip()
        if not user_id:
            hint = "not authorized yet — paste the client id and click Authorize" \
                   if cfg.get("client_id") else "no client id set"
            return {"authenticated": False, "who": "", "detail": hint}
        try:
            with httpx.Client(base_url=API, headers={"User-Agent": UA}, timeout=30) as c:
                r = c.get(f"/users/{user_id}",
                          params=self._params({"site": self._sites()[0]}))
                if r.status_code != 200:
                    err = r.json()
                    return {"authenticated": False, "who": "", "detail": str(err.get("error_message") or r.text[:120])}
                u = (r.json().get("items") or [{}])[0]
                who = f"{u.get('display_name', '')} ({u.get('reputation', 0)} rep)"
                if cfg.get("access_token"):
                    detail = ("token ok" if cfg.get("api_key")
                              else "token saved — paste the API key too, SE needs it for deletions")
                else:
                    detail = "read-only — no token yet (Authorize to enable deletion)"
                return {"authenticated": bool(cfg.get("access_token")), "who": who, "detail": detail}
        except Exception as e:  # noqa: BLE001
            return {"authenticated": False, "who": "", "detail": str(e)[:200]}

    # -- enumeration ---------------------------------------------------------------------
    def _iter_stream(self, c: httpx.Client, site: str, stream: str,
                     fromdate: int | None, todate: int | None):
        path, need_filter = STREAMS[stream]
        page = 1
        while True:
            params = self._params({
                "site": site, "order": "desc", "sort": "creation",
                "pagesize": 100, "page": page,
            })
            if need_filter:
                params["filter"] = BODY_FILTER
            if fromdate:
                params["fromdate"] = fromdate
            if todate:
                params["todate"] = todate
            r = c.get(f"/users/{self.config().get('user_id')}" f"/{path}", params=params)
            if r.status_code != 200:
                err = r.json()
                raise RuntimeError(f"{site}/{stream}: {err.get('message') or r.text[:120]}")
            data = r.json()
            for it in data.get("items") or []:
                yield it
            if not data.get("has_more"):
                break
            if (data.get("quota_remaining") or 999) <= 1:
                raise RuntimeError("daily API quota exhausted — add an api_key (10k/day) and re-run tomorrow")
            page += 1
            time.sleep(0.3)

    def list_items(self, f: Filter, progress=None):
        emitted = 0
        s_dt, u_dt = f.since_dt(), f.until_dt()
        fromdate = int(s_dt.timestamp()) if s_dt else None
        todate = int(u_dt.timestamp()) if u_dt else None
        with httpx.Client(base_url=API, headers={"User-Agent": UA}, timeout=30) as c:
            for site in self._sites():
                for kind in ("question", "answer", "comment"):
                    if f.types and kind not in f.types:
                        continue
                    for post in self._iter_stream(c, site, kind, fromdate, todate):
                        item = self._to_item(site, kind, post)
                        if item is None:
                            continue
                        if f.matches(item):
                            emitted += 1
                            yield item
                            if progress:
                                progress(emitted)
                            if f.max_items and emitted >= f.max_items:
                                return

    @staticmethod
    def _to_item(site: str, kind: str, post: dict) -> Item | None:
        ts_raw = post.get("creation_date")
        if not ts_raw:
            return None
        ts = datetime.fromtimestamp(int(ts_raw), tz=timezone.utc)
        if kind == "question":
            text = f"{post.get('title', '')}\n{' '.join(post.get('tags') or [])}".strip()
            pid = post.get("question_id")
        elif kind == "answer":
            text = f"{post.get('body', '')}  [on: {post.get('title', '')}]".strip()
            pid = post.get("answer_id")
        else:
            text = (post.get("body") or "").strip()
            pid = post.get("comment_id")
        if not pid:
            return None
        return Item(
            id=f"{site}:{pid}",
            platform="stackexchange",
            kind=kind,
            text=text[:1000],
            created_at=ts,
            url=post.get("link", ""),
            extra={"site": site, "se_id": str(pid)},
        )

    # -- deletion ---------------------------------------------------------------------
    def delete_item(self, item: Item) -> None:
        self._require_token()
        site = item.extra.get("site") or self._sites()[0]
        path = {"question": "/questions", "answer": "/answers", "comment": "/comments"}[item.kind]
        with httpx.Client(base_url=API, headers={"User-Agent": UA}, timeout=30) as c:
            r = c.delete(f"{path}/{item.extra.get('se_id')}",
                         params=self._params({"site": site}))
            if r.status_code in (200, 204):
                return
            body = r.text.lower()
            if r.status_code == 404 or "not found" in body:
                return  # already gone
            err = {}
            try:
                err = r.json()
            except Exception:  # noqa: BLE001
                pass
            raise RuntimeError(f"{err.get('message') or r.text[:160]}")

    # -- edit (anonymize in place) -------------------------------------------------
    supports_edit = True  # questions, answers and comments all have editable bodies

    def edit_item(self, item: Item, text: str) -> None:
        self._require_token()
        site = item.extra.get("site") or self._sites()[0]
        path = {"question": "/questions", "answer": "/answers", "comment": "/comments"}[item.kind]
        with httpx.Client(base_url=API, headers={"User-Agent": UA}, timeout=30) as c:
            r = c.post(f"{path}/{item.extra.get('se_id')}",
                       params=self._params({"site": site, "body": text}))
            if r.status_code in (200, 204):
                return
            body = r.text.lower()
            if r.status_code == 404 or "not found" in body:
                return  # already gone
            err = {}
            try:
                err = r.json()
            except Exception:  # noqa: BLE001
                pass
            raise RuntimeError(f"{err.get('error_message') or err.get('message') or r.text[:160]}")
