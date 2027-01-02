"""GitLab connector.

Uses a personal access token (api scope). Works with gitlab.com by default —
paste your instance URL for self-hosted GitLab. Lists issues and merge requests
you created across all projects you can see; deletes them outright (unlike GitHub,
GitLab has true delete).
"""
from __future__ import annotations

import time
from datetime import datetime

import httpx

from ..browser import api_headers
from ..filters import Filter
from .base import Connector, Item


class GitLabConnector(Connector):
    name = "gitlab"
    display_name = "GitLab"
    kinds = ["issue", "merge_request"]
    login_hint = (
        "Create a personal access token at gitlab.com → Preferences → Access Tokens "
        "(scope: api) and paste it here. For self-hosted GitLab, also set the instance URL "
        "(e.g. https://git.example.com)."
    )
    auth_fields = [
        ("token", "Personal access token"),
        ("base_url", "Instance URL (blank = gitlab.com)"),
    ]

    def _base(self) -> str:
        raw = (self.config().get("base_url") or "https://gitlab.com").strip().rstrip("/")
        if not raw.startswith(("http://", "https://")):
            raw = "https://" + raw
        return raw

    def _headers(self) -> dict:
        tok = self.config().get("token", "")
        if not tok:
            raise RuntimeError("No token set")
        return {**api_headers(), "Authorization": f"Bearer {tok}"}

    # -- status ------------------------------------------------------------------
    def status(self) -> dict:
        if not self.config().get("token"):
            return {"authenticated": False, "who": "", "detail": "No token set"}
        try:
            r = httpx.get(f"{self._base()}/api/v4/user", headers=self._headers(), timeout=30)
            if r.status_code == 401:
                return {"authenticated": False, "who": "", "detail": "Token rejected (401) — needs the 'api' scope"}
            r.raise_for_status()
            me = r.json()
            return {"authenticated": True, "who": f"@{me.get('username', '?')}", "detail": ""}
        except Exception as e:  # noqa: BLE001
            return {"authenticated": False, "who": "", "detail": str(e)[:200]}

    # -- enumeration ---------------------------------------------------------------
    def list_items(self, f: Filter, progress=None):
        wanted = f.types or set(self.kinds)
        emitted = 0
        with httpx.Client(timeout=30) as c:
            streams = []
            if "issue" in wanted:
                streams.append(("issue", "/api/v4/issues", "created_at"))
            if "merge_request" in wanted:
                streams.append(("merge_request", "/api/v4/merge_requests", "created_at"))
            for kind, path, ts_field in streams:
                page = 1
                while True:
                    r = c.get(
                        f"{self._base()}{path}",
                        params={"scope": "created_by_me", "state": "all", "per_page": 100,
                                "sort": "asc", "page": page},
                        headers=self._headers(),
                    )
                    r.raise_for_status()
                    rows = r.json()
                    if not isinstance(rows, list) or not rows:
                        break
                    for row in rows:
                        ts = datetime.fromisoformat(row[ts_field].replace("Z", "+00:00"))
                        title = (row.get("title") or "").strip()
                        body = (row.get("description") or "").strip()
                        item = Item(
                            id=f"{row['project_id']}!{row['iid']}",
                            platform=self.name,
                            kind=kind,
                            text=f"{title}\n{body}".strip()[:1000],
                            created_at=ts,
                            url=row.get("web_url", ""),
                            extra={"project_id": row["project_id"], "iid": row["iid"],
                                   "state": row.get("state", "")},
                        )
                        if f.matches(item):
                            emitted += 1
                            yield item
                            if progress:
                                progress(emitted)
                            if f.max_items and emitted >= f.max_items:
                                return
                    # GitLab pages oldest-first; stop once past the until bound
                    u = f.until_dt()
                    if u and ts > u:
                        break
                    nxt = r.headers.get("x-next-page")
                    if not nxt:
                        break
                    page = int(nxt)
                    time.sleep(0.3)

    # -- deletion ------------------------------------------------------------------
    def delete_item(self, item: Item) -> None:
        project_id, iid = item.extra["project_id"], item.extra["iid"]
        path = "issues" if item.kind == "issue" else "merge_requests"
        r = httpx.delete(
            f"{self._base()}/api/v4/projects/{project_id}/{path}/{iid}",
            headers=self._headers(), timeout=30,
        )
        if r.status_code == 404:
            return  # already gone
        r.raise_for_status()
