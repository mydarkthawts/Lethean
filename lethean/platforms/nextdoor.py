"""Nextdoor connector — your neighborhood posts, via your logged-in web session.

Setup (free, ~2 minutes):
  1. Log in to nextdoor.com in your browser.
  2. DevTools (F12) → Network tab → refresh → click any request to
     www.nextdoor.com → Request Headers → copy the entire value of the
     `cookie` header here (it must contain `sessionid` and `csrftoken`).

Nextdoor's web app is a React SPA on top of one GraphQL endpoint
(`POST /tools/graphql/api/graphql/`, authenticated by your session cookie +
the X-CSRFTOKEN header). The schema has no public docs, so this connector
introspects it once with your live session, discovers the post-listing field
and the delete mutation from the actual field names, and caches the result —
if Nextdoor renames things later, re-login (clears the cache) and it
re-discovers. If introspection is ever disabled even for logged-in users,
it falls back to a set of known candidate queries.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone

import httpx

from ..browser import api_headers
from ..filters import Filter
from .base import Connector, Item

WEB = "https://www.nextdoor.com"
GQL_PATH = "/tools/graphql/api/graphql/"

# Field names we care about when shaping a discovered post type.
_TIME_FIELDS = ("createdAt", "createdTime", "postedAt", "datePosted", "timestamp", "time")
_TEXT_FIELDS = ("body", "text", "message", "caption", "description", "content")
_ID_FIELDS = ("shareId", "postShareId", "id", "postId", "uuid")
_URL_FIELDS = ("url", "permalink", "link", "shareLink", "permalinkUrl")


def _parse_ts(v) -> datetime:
    """Nextdoor sends epoch seconds or ISO strings; normalize to UTC."""
    if not v:
        return datetime.now(timezone.utc)
    try:
        if isinstance(v, (int, float)):
            return datetime.fromtimestamp(float(v), tz=timezone.utc)
        s = str(v).strip()
        if s.isdigit():
            return datetime.fromtimestamp(int(s), tz=timezone.utc)
        iso = re.sub(r"[Zz]$", "+00:00", s)
        dt = datetime.fromisoformat(iso)
        return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except Exception:  # noqa: BLE001
        return datetime.now(timezone.utc)


def _type_name(t) -> str:
    """Unwrap GraphQL introspection type refs (NON_NULL/LIST wrappers)."""
    while isinstance(t, dict):
        if t.get("kind") == "NON_NULL":
            t = t.get("ofType")
        elif t.get("kind") == "LIST":
            t = t.get("ofType")
        else:
            break
    return (t or {}).get("name", "") if isinstance(t, dict) else ""


class NextdoorConnector(Connector):
    name = "nextdoor"
    display_name = "Nextdoor"
    kinds = ["post"]
    delete_delay = 0.8
    login_hint = (
        "Click Connect and log in as usual in the window that opens \u2014 the cookie header (sessionid + csrftoken) is picked up from the session automatically."
    )
    auth_fields = [
        ("cookie_header", "Full cookie header value from a nextdoor.com request"),
    ]
    door = {"url": "https://www.nextdoor.com/", "mode": "cookies", "field": "cookie_header"}

    # -- helpers ------------------------------------------------------------------
    def _cookie(self) -> str:
        c = (self.config().get("cookie_header") or "").strip()
        return c.replace("cookie:", "").strip() if c else ""

    def _csrf(self) -> str:
        m = re.search(r"(?:^|;\s*)csrftoken=([^;]+)", self._cookie())
        return m.group(1) if m else ""

    def _client(self) -> httpx.Client:
        headers = api_headers()
        headers["Referer"] = WEB + "/"
        c = httpx.Client(headers=headers, timeout=30, follow_redirects=True)
        cookie = self._cookie()
        if cookie:
            c.headers["Cookie"] = cookie
        return c

    def _gql(self, c: httpx.Client, query: str, variables: dict | None = None) -> dict:
        body = {"query": query}
        if variables:
            body["variables"] = variables
        headers = {"Content-Type": "application/json"}
        csrf = self._csrf()
        if csrf:
            headers["X-CSRFTOKEN"] = csrf
        r = c.post(WEB + GQL_PATH, json=body, headers=headers)
        if r.status_code == 403:
            raise RuntimeError(
                "Nextdoor returned 403 — session expired or bot check (VPN/datacenter IP). "
                "Re-paste the cookie header after a fresh login."
            )
        if r.status_code != 200:
            raise RuntimeError(f"Nextdoor GraphQL HTTP {r.status_code}: {r.text[:150]}")
        try:
            data = r.json()
        except Exception:  # noqa: BLE001
            raise RuntimeError(f"Nextdoor returned non-JSON (bot check?): {r.text[:150]!r}")
        if isinstance(data, dict) and data.get("errors") and not data.get("data"):
            msg = data["errors"][0].get("message", "")
            raise RuntimeError(f"Nextdoor GraphQL error: {msg[:200]}")
        return (data or {}).get("data") or {}

    # -- schema discovery -----------------------------------------------------------
    def _schema(self, c: httpx.Client) -> dict:
        """Introspect once and cache in config. Returns {'types': {name: [fields]}}."""
        cached = self.config().get("_schema")
        if cached:
            try:
                return json.loads(cached)
            except Exception:  # noqa: BLE001
                pass
        q = (
            "{ __schema { types { name kind fields { name args { name } "
            "type { name kind ofType { name kind ofType { name } } } } } } }"
        )
        data = self._gql(c, q)
        schema: dict = {"types": {}}
        for t in (data.get("__schema") or {}).get("types", []):
            if not t.get("fields"):
                continue
            fields = []
            for f in t["fields"]:
                fields.append({
                    "name": f["name"],
                    "type": _type_name(f.get("type")),
                    "args": [a["name"] for a in (f.get("args") or [])],
                })
            schema["types"][t["name"]] = fields
        cfg = self.config()
        cfg["_schema"] = json.dumps(schema)
        self.save_config(cfg)
        return schema

    @staticmethod
    def _fields_of(types: dict, name: str) -> list[dict]:
        """Fields of one type; `types` is the {type_name: [field]} mapping."""
        return (types or {}).get(name, [])

    def _discover(self, c: httpx.Client) -> dict:
        """Find (a) how to list the user's posts and (b) how to delete one.

        Returns {'container': (owner, field_name, conn_type, args) | None,
                 'id_field': str, 'delete_mutation': str} from the live schema.
        """
        schema = self._schema(c)
        types = schema.get("types", {})

        def is_post_like(tname: str) -> bool:
            if not re.search(r"(post|share)", tname, re.I):
                return False
            names = {f["name"] for f in self._fields_of(types, tname)}
            return bool(names & set(_TEXT_FIELDS)) and bool(names & set(_TIME_FIELDS))

        post_types = [t for t in types if is_post_like(t)]

        def rank(t: str) -> int:
            low = t.lower()
            score = 0
            if "user" in low or low == "post":
                score += 2
            if any(x in low for x in ("business", "entity", "agency", "page")):
                score -= 1
            return -score

        post_types.sort(key=rank)

        # where posts are listed: a field on `me`'s type returning a connection
        # or list of a post-like type, named posts/shares/activity-ish.
        container = None
        me_field = next((f for f in types.get("Query", []) if f["name"] == "me"), None)
        if me_field and me_field.get("type"):
            owner_fields = self._fields_of(types, me_field["type"])
            for f in owner_fields:
                if not re.search(r"(post|share|activit)", f["name"], re.I):
                    continue
                t = f["type"]
                conn_fields = self._fields_of(types, t)
                has_items = any(c["name"] in ("edges", "nodes", "items") for c in conn_fields)
                if has_items or t in post_types:
                    container = ("me", f["name"], t, f["args"])
                    break
        if not container:  # try top-level Query fields
            for f in types.get("Query", []):
                if not re.search(r"(post|share)", f["name"], re.I):
                    continue
                t = f["type"]
                conn_fields = self._fields_of(types, t)
                if any(c["name"] in ("edges", "nodes", "items") for c in conn_fields) or t in post_types:
                    container = (None, f["name"], t, f["args"])
                    break

        # which id field of the discovered post type to use for deletion,
        # and which fields to actually request (only ones that exist on the type)
        id_field = ""
        sel_fields: list[str] = []
        if container:
            leaf_type = container[2]
            conn_fields = self._fields_of(types, leaf_type)
            node_t = next((c.get("type") for c in conn_fields if c["name"] == "node"), None)
            nodes_t = next((c.get("type") for c in conn_fields if c["name"] in ("nodes", "items")), None)
            if node_t:
                leaf_type = node_t
            elif nodes_t:
                leaf_type = nodes_t
            post_fields = self._fields_of(types, leaf_type)
            names = {f["name"] for f in post_fields}
            id_field = next((f for f in _ID_FIELDS if f in names), "")
            sel_fields = [f for f in (_ID_FIELDS + _TEXT_FIELDS + _TIME_FIELDS + _URL_FIELDS) if f in names]
            if not sel_fields:
                sel_fields = list(names)[:8]

        # delete mutation: any mutation named delete+Post/Share
        delete_mutation = ""
        for f in self._fields_of(types, "Mutation"):
            if re.match(r"^delete", f["name"]) and re.search(r"(post|share)", f["name"], re.I):
                delete_mutation = f["name"]
                break

        return {"container": container, "id_field": id_field,
                "sel": " ".join(sel_fields) or "id",
                "delete_mutation": delete_mutation}

    # -- status --------------------------------------------------------------------
    def status(self) -> dict:
        cfg = self.config()
        if not (cfg.get("cookie_header") or "").strip():
            return {"authenticated": False, "who": "", "detail": "No cookie header set"}
        try:
            with self._client() as c:
                data = self._gql(c, "query { me { id firstName lastName } }")
            me = data.get("me") or {}
            if not me.get("id"):
                return {"authenticated": False, "who": "",
                        "detail": "GraphQL reachable but `me` is empty — session may be expired; re-paste the cookie"}
            who = " ".join(x for x in (me.get("firstName"), me.get("lastName")) if x) or f"nd:{str(me['id'])[:8]}"
            return {"authenticated": True, "who": who,
                    "detail": "Logged in — posts are read through the live GraphQL schema"}
        except Exception as e:  # noqa: BLE001
            return {"authenticated": False, "who": "", "detail": str(e)[:200]}

    # -- enumeration ---------------------------------------------------------------
    def list_items(self, f: Filter, progress=None):
        if "post" not in (f.types or {"post"}):
            return
        with self._client() as c:
            info = self._discover(c)
            container = info["container"]
            if not container:
                raise RuntimeError(
                    "Connected, but no post-listing field found in Nextdoor's schema (it may have "
                    "been reorganized). Re-login to force a fresh introspection; if that still "
                    "fails, delete manually from your Nextdoor profile."
                )
            _owner, field_name, conn_type, args = container
            sel = info.get("sel") or "id"
            paged = "after" in args or "first" in args
            cursor = None
            emitted = 0
            while True:
                if paged:
                    page_args = "first: 50" + (f', after: "{cursor}"' if cursor else "")
                    frag = (f"{field_name}({page_args}) {{ hasNext pageInfo {{ hasNext endCursor }} "
                            f"edges {{ cursor node {{ {sel} }} }} }}")
                else:
                    frag = f"{field_name} {{ {sel} }}"
                query = (f"query {{ me {{ id {frag} }} }}") if _owner == "me" else f"query {{ {frag} }}"
                data = self._gql(c, query)
                node = (data.get("me") or data).get(field_name) or {}
                edges = node.get("edges") or node.get("nodes") or node.get("items") or []
                if not edges and isinstance(node, list):
                    edges = node
                for e in edges:
                    post = e.get("node", e) if isinstance(e, dict) else {}
                    if not isinstance(post, dict) or not any(
                            k in post for k in _TEXT_FIELDS + ("id", "shareId")):
                        continue
                    ts = _parse_ts(next((post.get(k) for k in _TIME_FIELDS if post.get(k)), None))
                    text = next((str(post[k]) for k in _TEXT_FIELDS if post.get(k)), "")
                    pid = str(next((post.get(k) for k in _ID_FIELDS if post.get(k)), ""))
                    url = next((str(post[k]) for k in _URL_FIELDS if post.get(k)), "")
                    item = Item(
                        id=f"nextdoor:post:{pid}" if pid else f"nextdoor:post:{hash(text + str(ts))}",
                        platform=self.name,
                        kind="post",
                        text=text[:1000],
                        created_at=ts,
                        url=url if url.startswith("http") else (WEB + "/" + url.lstrip("/") if url else ""),
                        extra={"share_id": pid},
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
                if paged:
                    pi = node.get("pageInfo") or {}
                    if pi.get("hasNext") is not None:
                        nxt = pi.get("endCursor") if pi.get("hasNext") else None
                    elif node.get("hasNext") is not None:
                        nxt = edges[-1].get("cursor") if (node.get("hasNext") and edges) else None
                    else:
                        nxt = edges[-1].get("cursor") if edges else None
                    cursor = nxt
                    if not cursor or not edges:
                        break
                else:
                    break

    # -- deletion ------------------------------------------------------------------
    def delete_item(self, item: Item) -> None:
        share_id = item.extra.get("share_id") or ""
        if not share_id:
            raise RuntimeError(
                "No post id captured for this item (Nextdoor schema may have changed) — "
                "delete manually at " + item.url
            )
        with self._client() as c:
            info = self._discover(c)
            mutation = info["delete_mutation"]
            if mutation:
                candidates = [
                    (f"mutation Del($v: ID!) {{ {mutation}(id: $v) }}", {"v": share_id}),
                    (f"mutation Del($input: {{postShareId: String}}) {{ {mutation}(input: $input) }}",
                     {"input": {"postShareId": share_id}}),
                ]
            else:
                candidates = [
                    ("mutation Del($id: ID!) { deletePost(id: $id) }", {"id": share_id}),
                    ("mutation Del($input: {postShareId: String}) { deletePost(input: $input) }",
                     {"input": {"postShareId": share_id}}),
                ]
            last_err = ""
            for q, variables in candidates:
                try:
                    self._gql(c, q, variables)
                    return
                except RuntimeError as e:
                    last_err = str(e)
            raise RuntimeError(
                f"Nextdoor delete failed for {share_id}: {last_err[:160]} — "
                "delete manually at " + item.url
            )

    def logout(self):
        cfg = self.config()
        cfg.pop("_schema", None)  # force re-introspection on next login
        if cfg:
            self.save_config(cfg)
        else:
            super().logout()
