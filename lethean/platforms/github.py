"""GitHub connector.

Uses a personal access token (Settings → Developer settings → Tokens → fine-grained
or classic with repo scope). Lists issues and pull requests you authored across
your repos and "deletes" them by closing — GitHub has no true delete for issues.
"""
from __future__ import annotations

import time
from datetime import datetime, timezone

import httpx

from ..filters import Filter
from .base import Connector, Item

API = "https://api.github.com"


class GitHubConnector(Connector):
    name = "github"
    display_name = "GitHub"
    kinds = ["issue", "pr", "star", "gist", "follow"]
    login_hint = (
        "Create a personal access token at github.com → Settings → Developer settings → "
        "Personal access tokens (classic, 'repo' scope) and paste it here."
    )
    auth_fields = [("token", "Personal access token")]

    def _headers(self) -> dict:
        cfg = self.config()
        tok = cfg.get("token", "")
        if not tok:
            raise RuntimeError("No token configured")
        from ..browser import api_headers
        return {
            **api_headers(),
            "Authorization": f"Bearer {tok}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }

    # -- status ------------------------------------------------------------------
    def status(self) -> dict:
        if not self.config().get("token"):
            return {"authenticated": False, "who": "", "detail": "No token set"}
        try:
            r = httpx.get(f"{API}/user", headers=self._headers(), timeout=30)
            r.raise_for_status()
            me = r.json()
            return {"authenticated": True, "who": f"@{me['login']}", "detail": ""}
        except Exception as e:  # noqa: BLE001
            return {"authenticated": False, "who": "", "detail": str(e)[:200]}

    # -- enumeration ---------------------------------------------------------------
    def list_items(self, f: Filter, progress=None):
        wanted = f.types or {"issue", "pr", "star", "gist", "follow"}
        if not wanted.isdisjoint({"issue", "pr"}):
            yield from self._list_issues(f, progress)
        if "star" in wanted:
            yield from self._list_stars(f, progress)
        if "gist" in wanted:
            yield from self._list_gists(f, progress)
        if "follow" in wanted:
            yield from self._list_following(f, progress)

    def _list_issues(self, f: Filter, progress=None):
        emitted = 0
        with httpx.Client(timeout=30) as c:
            # everything you authored, across all repos (search API, newest first)
            url = f"{API}/search/issues"
            params = {
                "q": "author:@me is:open",
                "sort": "created",
                "order": "desc",
                "per_page": 100,
            }
            page = 1
            while True:
                r = c.get(url, params={**params, "page": page}, headers=self._headers())
                r.raise_for_status()
                data = r.json()
                items = data.get("items") or []
                if not items:
                    break
                for it in items:
                    ts = datetime.fromisoformat(it["created_at"].replace("Z", "+00:00"))
                    is_pr = "pull_request" in it
                    item = Item(
                        id=str(it["number"]),
                        platform=self.name,
                        kind="pr" if is_pr else "issue",
                        # title + body so keyword filters match the full text
                        text=f"{it.get('title') or ''}\n{(it.get('body') or '').strip()}".strip()[:1000],
                        created_at=ts,
                        url=it.get("html_url", ""),
                        extra={
                            "repo": it.get("repository_url", "").replace(API + "/", ""),
                            "state": it.get("state", "open"),
                            "is_pr": is_pr,
                        },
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
                if page * 100 >= int(data.get("total_count", 0)):
                    break
                page += 1
                time.sleep(0.4)

    def _list_stars(self, f: Filter, progress=None):
        """Repos you starred — GET /user/starred."""
        emitted = 0
        page = 1
        with httpx.Client(timeout=30) as c:
            while True:
                r = c.get(f"{API}/user/starred", params={"per_page": 100, "page": page},
                          headers=self._headers())
                r.raise_for_status()
                repos = r.json()
                if not isinstance(repos, list) or not repos:
                    break
                for repo in repos:
                    ts_raw = repo.get("starred_at") or repo.get("pushed_at") or ""
                    try:
                        ts = datetime.fromisoformat(ts_raw.replace("Z", "+00:00"))
                    except ValueError:
                        continue
                    full = repo.get("full_name", "")
                    item = Item(
                        id=f"star:{full}",
                        platform=self.name,
                        kind="star",
                        text=(repo.get("description") or full)[:1000],
                        created_at=ts,
                        url=repo.get("html_url", ""),
                        extra={"owner": full.split("/")[0] if "/" in full else "",
                               "repo_path": full},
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
                page += 1
                time.sleep(0.4)

    def _list_gists(self, f: Filter, progress=None):
        """Your gists — GET /gists."""
        emitted = 0
        page = 1
        with httpx.Client(timeout=30) as c:
            while True:
                r = c.get(f"{API}/gists", params={"per_page": 100, "page": page},
                          headers=self._headers())
                r.raise_for_status()
                gists = r.json()
                if not isinstance(gists, list) or not gists:
                    break
                for g in gists:
                    ts_raw = g.get("created_at", "")
                    try:
                        ts = datetime.fromisoformat(ts_raw.replace("Z", "+00:00"))
                    except ValueError:
                        continue
                    first_file = next(iter(g.get("files", {}).values()), {})
                    item = Item(
                        id=f"gist:{g['id']}",
                        platform=self.name,
                        kind="gist",
                        text=((g.get("description") or "") or (first_file.get("filename") or "gist"))[:1000],
                        created_at=ts,
                        url=g.get("html_url", ""),
                        extra={"gist_id": g["id"], "public": bool(g.get("public"))},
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
                page += 1
                time.sleep(0.4)

    def _list_following(self, f: Filter, progress=None):
        """Accounts you follow — GET /user/following (no follow timestamp; dated now)."""
        emitted = 0
        page = 1
        with httpx.Client(timeout=30) as c:
            while True:
                r = c.get(f"{API}/user/following", params={"per_page": 100, "page": page},
                          headers=self._headers())
                r.raise_for_status()
                users = r.json()
                if not isinstance(users, list) or not users:
                    break
                now = datetime.now(timezone.utc)
                for u in users:
                    item = Item(
                        id=f"follow:{u['login']}",
                        platform=self.name,
                        kind="follow",
                        text=f"@{u['login']}"[:1000],
                        created_at=now,
                        url=u.get("html_url", ""),
                        extra={"login": u["login"]},
                    )
                    if f.matches(item):
                        emitted += 1
                        yield item
                        if progress:
                            progress(emitted)
                        if f.max_items and emitted >= f.max_items:
                            return
                page += 1
                time.sleep(0.4)

    # -- deletion --------------------------------------------------------------------
    def delete_item(self, item: Item) -> None:
        """Close the issue/PR (GitHub's notion of 'removing' it from active lists)."""
        if item.kind == "star":
            with httpx.Client(timeout=30) as c:
                r = c.delete(f"{API}/user/starred/{item.extra.get('repo_path', '')}",
                             headers=self._headers())
                if r.status_code in (200, 204, 404):
                    return
                raise RuntimeError(f"HTTP {r.status_code}: {r.text[:160]}")
        if item.kind == "gist":
            with httpx.Client(timeout=30) as c:
                r = c.delete(f"{API}/gists/{item.extra.get('gist_id', '')}", headers=self._headers())
                if r.status_code in (200, 204, 404):
                    return
                raise RuntimeError(f"HTTP {r.status_code}: {r.text[:160]}")
        if item.kind == "follow":
            with httpx.Client(timeout=30) as c:
                r = c.delete(f"{API}/user/following/{item.extra.get('login', '')}",
                             headers=self._headers())
                if r.status_code in (200, 204, 404):
                    return
                raise RuntimeError(f"HTTP {r.status_code}: {r.text[:160]}")
        repo = item.extra.get("repo", "")
        with httpx.Client(timeout=30) as c:
            r = c.post(
                f"{API}/repos/{repo}/issues/{item.id}",
                json={"state": "closed"},
                headers=self._headers(),
            )
            if r.status_code in (200, 204):
                return
            if r.status_code == 404:
                return
            raise RuntimeError(f"HTTP {r.status_code}: {r.text[:160]}")

    # -- edit (anonymize in place) -------------------------------------------------
    supports_edit = True
    edit_kinds = ["issue", "pr"]  # overwrites the body; stars/gists/follows have none

    def edit_item(self, item: Item, text: str) -> None:
        repo = item.extra.get("repo", "")
        with httpx.Client(timeout=30) as c:
            # overwrite both title and body — the title is public too
            r = c.patch(f"{API}/repos/{repo}/issues/{item.id}", json={"title": text, "body": text},
                        headers=self._headers())
            if r.status_code in (200, 204):
                return
            if r.status_code == 404:
                return
            raise RuntimeError(f"HTTP {r.status_code}: {r.text[:160]}")


def _has_next(r: httpx.Response) -> bool:
    link = r.headers.get("Link", "")
    return 'rel="next"' in link
