"""Auto-update check against GitHub Releases (v0.4.30).

The owner's spec, kept honest: ONE optional outbound request, unauthenticated,
behind the Settings -> About toggles (default: on app start only). No telemetry
— nothing beyond the request itself ever leaves this machine, and a failed
check is data ({ok: false, error}), never a crash. The repo may not exist yet
(no releases published): a 404 answers with a plain-language note instead of
pretending there is an update.

Design notes:
- The 30-minute server-side cache keeps a busy "Check now" finger far below
  GitHub's 60-req/h anonymous limit; force=1 bypasses it for the manual button.
- Version comparison is a plain integer-tuple compare on the digit groups of
  the tag (a leading "v" is stripped) — good enough for semver-shaped tags and
  honest about weird ones (non-comparable tags simply never mark "available").
- Repo is overridable with LTHEAN_UPDATE_REPO="owner/name" so a fork or the
  planned Lethean rename (v0.5.0) can point the check somewhere else without
  a code change.
"""
import os
import re
import time

import httpx


def _outbound_ua() -> str:
    """Browser identity from Settings -> Appearance (see server._outbound_ua)."""
    try:
        from lethean import browser as _br
        return _br.user_agent()
    except Exception:
        from lethean import browser as _br
        return _br.PROFILES[_br._DEFAULT]["ua"]

REPO = os.environ.get("LTHEAN_UPDATE_REPO", "mydarkthawts/Lethean")
CACHE_S = 30 * 60
_cache: dict = {"at": 0.0, "data": None}


def _ver_tuple(v: str):
    """(1,2,3) from "v1.2.3" / "1.2.3" / "1.2.3-rc1"; None when not comparable."""
    m = re.match(r"^v?(\d+(?:\.\d+)*)", str(v or "").strip())
    if not m:
        return None
    return tuple(int(x) for x in m.group(1).split("."))


def check(current: str, force: bool = False) -> dict:
    """One GitHub Releases check. Returns a dict that ALWAYS has "ok"; on any
    failure it carries an honest "error" string instead of raising."""
    now = time.time()
    if not force and _cache["data"] is not None and now - _cache["at"] < CACHE_S:
        return dict(_cache["data"], cached=True)
    base = {
        "ok": True, "current": current, "latest": None, "available": False,
        "url": f"https://github.com/{REPO}/releases", "notes": "",
        "published_at": "", "repo": REPO,
    }
    try:
        r = httpx.get(
            f"https://api.github.com/repos/{REPO}/releases/latest",
            headers={"User-Agent": _outbound_ua(),
                     "Accept": "application/vnd.github+json"},
            timeout=10, follow_redirects=True,
        )
        if r.status_code == 404:
            data = dict(base, ok=False,
                        error=f"No GitHub release found at github.com/{REPO} yet — "
                              "nothing to compare against. Publish a release (tag "
                              "vX.Y.Z) and this check will work.")
        elif r.status_code != 200:
            data = dict(base, ok=False,
                        error=f"GitHub returned HTTP {r.status_code} — "
                              "checked nothing, updated nothing.")
        else:
            rel = r.json() or {}
            tag = str(rel.get("tag_name") or "").strip()
            latest = _ver_tuple(tag)
            cur = _ver_tuple(current)
            data = dict(base,
                        latest=tag.lstrip("v") or None,
                        available=bool(latest and cur and latest > cur),
                        url=str(rel.get("html_url") or base["url"]),
                        notes=str(rel.get("body") or "")[:4000],
                        published_at=str(rel.get("published_at") or ""))
    except httpx.HTTPError as e:
        data = dict(base, ok=False,
                    error=f"Could not reach GitHub: {str(e)[:140]}")
    except ValueError:
        data = dict(base, ok=False, error="GitHub answered with something that "
                                          "was not JSON — treated as no update.")
    _cache["at"] = now
    _cache["data"] = data
    return dict(data)
