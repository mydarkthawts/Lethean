"""Browser-like identity for outbound requests.

Platforms without an official API fingerprint traffic - user-agent, accept
headers, TLS stack. A request signed `python-httpx/1.x` reads as a bot; one
signed by a current desktop browser does not. We pick ONE identity and use it
everywhere (consistency matters more than which browser): the default is the
current Chrome stable on Windows, because that is the single most common real
fingerprint out there.

Three ways to choose the identity, in priority order:

1. Settings UI -> Privacy & consent -> "Web identity" (persisted in the
   database, applied at startup and immediately on change; v0.4.34+).
2. Environment variables (power users / tests):
       LTHEAN_BROWSER=chrome-mac      # preset key (aliases: chrome,
                                          # firefox, safari still work)
       LTHEAN_UA="..."                # raw override; wins over the preset
3. The built-in default (chrome-win).

Preset keys (v0.4.34): chrome-win (default), chrome-mac, chrome-linux,
chrome-android, firefox-win, safari-mac, safari-ios. Client-hint headers
(sec-ch-ua*) are sent ONLY for the Chromium presets and always match the
chosen profile - a macOS Chrome never claims to be Windows.

Honest limits (also stated in the Settings card): the User-Agent is ONE of
many signals. TLS fingerprints, header order, timing and behaviour can still
mark a request as automated, and some sites answer with a CAPTCHA no header
can solve - those flows run in the watch browser (a real Chromium window the
user completes themselves), which keeps its own genuine browser identity.

Versions are current as of Dec 2026 (Chrome 158 stable, Firefox 158 - the most
widely deployed release per StatCounter, Safari 26 on macOS Tahoe / iOS 26).
Bumping a version or staying one or two behind "latest" both look like normal
users.
"""
from __future__ import annotations

import os

# F-031: the impersonated versions live in ONE place — bump these and every UA
# string below moves together (hand-edited strings went stale in a cycle).
_CHROME = "158.0.0.0"
_FIREFOX = "158.0"
_SAFARI_DESKTOP = "26.2"
_IOS_OS = "26_0"
_IOS_SAFARI = "26.0"
CHROME_UA = (f"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
             f"(KHTML, like Gecko) Chrome/{_CHROME} Safari/537.36")
FIREFOX_UA = (f"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:{_FIREFOX}) "
              f"Gecko/20100101 Firefox/{_FIREFOX}")
SAFARI_UA = (f"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
             f"(KHTML, like Gecko) Version/{_SAFARI_DESKTOP} Safari/605.1.15")
MAC_CHROME_UA = (f"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
                 f"(KHTML, like Gecko) Chrome/{_CHROME} Safari/537.36")
LINUX_CHROME_UA = (f"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                   f"(KHTML, like Gecko) Chrome/{_CHROME} Safari/537.36")
ANDROID_CHROME_UA = (f"Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 "
                     f"(KHTML, like Gecko) Chrome/{_CHROME} Mobile Safari/537.36")
IOS_SAFARI_UA = (f"Mozilla/5.0 (iPhone; CPU iPhone OS {_IOS_OS} like Mac OS X) "
                 f"AppleWebKit/605.1.15 (KHTML, like Gecko) Version/{_IOS_SAFARI} "
                 f"Mobile/15E148 Safari/604.1")

# key -> label, user-agent, sec-ch-ua-platform value, is-mobile, is-chromium.
# Aliases keep the pre-v0.4.34 keys (chrome/firefox/safari) working.
PROFILES: dict[str, dict] = {
    "chrome-win":     {"label": "Chrome — Windows",        "ua": CHROME_UA,         "platform": "Windows", "mobile": False, "chromium": True},
    "chrome-mac":     {"label": "Chrome — macOS",          "ua": MAC_CHROME_UA,     "platform": "macOS",   "mobile": False, "chromium": True},
    "chrome-linux":   {"label": "Chrome — Linux",          "ua": LINUX_CHROME_UA,   "platform": "Linux",   "mobile": False, "chromium": True},
    "chrome-android": {"label": "Chrome — Android",        "ua": ANDROID_CHROME_UA, "platform": "Android", "mobile": True,  "chromium": True},
    "firefox-win":    {"label": "Firefox — Windows",       "ua": FIREFOX_UA,        "platform": "Windows", "mobile": False, "chromium": False},
    "safari-mac":     {"label": "Safari — macOS",          "ua": SAFARI_UA,         "platform": "macOS",   "mobile": False, "chromium": False},
    "safari-ios":     {"label": "Safari — iPhone",         "ua": IOS_SAFARI_UA,     "platform": "iOS",     "mobile": True,  "chromium": False},
}
_ALIASES = {"chrome": "chrome-win", "firefox": "firefox-win", "safari": "safari-mac"}
_DEFAULT = "chrome-win"
_CHROME_BRANDS = '"Chromium";v="158", "Google Chrome";v="158", "Not=A?Brand";v="99"'

# Set by the server at startup / on Settings change (and by tests). Wins over
# the environment; the environment wins over the built-in default.
_override: dict | None = None


def _resolve(name: str) -> str:
    """Preset key or alias -> canonical key ('' when unknown)."""
    n = (name or "").strip().lower()
    n = _ALIASES.get(n, n)
    return n if n in PROFILES else ""


def is_known_profile(name: str) -> bool:
    """Public validator for the Settings API (accepts legacy aliases too)."""
    return bool(_resolve(name))


def canonical_profile(name: str) -> str:
    """Public normalizer: alias/legacy key -> canonical preset key ('' if unknown)."""
    return _resolve(name)


def set_identity(profile: str | None = None, custom: str | None = None) -> None:
    """Apply a Settings-UI identity. custom wins over profile; both empty
    clears the override (back to env/default). Invalid profile keys are
    ignored rather than raising — a bad saved row must not wedge the app."""
    global _override
    custom = (custom or "").strip()
    if custom:
        _override = {"custom": custom[:400]}
        return
    key = _resolve(profile or "")
    _override = {"profile": key} if key else None


def current_identity() -> dict:
    """What is in effect right now, for the Settings card + /api/netid."""
    ua = user_agent()
    if _override and _override.get("custom"):
        return {"profile": "custom", "custom": True, "effective_ua": ua}
    key = (_override or {}).get("profile") or ""
    if not key and os.environ.get("LTHEAN_UA", "").strip():
        return {"profile": "custom", "custom": True, "effective_ua": ua}  # env raw UA
    key = key or _env_profile() or _DEFAULT
    return {"profile": key, "custom": False, "effective_ua": ua}


def _env_profile() -> str:
    """Built-in profile from the environment, or '' when none/unset."""
    if os.environ.get("LTHEAN_UA", "").strip():
        return ""
    return _resolve(os.environ.get("LTHEAN_BROWSER") or _DEFAULT)


def _profile_meta() -> dict | None:
    """PROFILES row for the preset in effect, or None for a custom UA."""
    if _override and _override.get("custom"):
        return None
    if _override and _override.get("profile"):
        return PROFILES[_override["profile"]]
    env_ua = os.environ.get("LTHEAN_UA", "").strip()
    if env_ua:
        return None
    key = _env_profile() or _DEFAULT
    return PROFILES[key]


def user_agent() -> str:
    # Priority: Settings-UI override > env LTHEAN_UA > env LTHEAN_BROWSER > default.
    if _override and _override.get("custom"):
        return _override["custom"]
    key = (_override or {}).get("profile") or ""
    if key:
        return PROFILES[key]["ua"]
    raw = os.environ.get("LTHEAN_UA", "").strip()
    if raw:
        return raw
    key = _env_profile() or _DEFAULT
    return PROFILES[key]["ua"]


def api_headers() -> dict:
    """Headers for JSON API calls - what a desktop browser's fetch()/XHR sends.

    Chromium-only client-hint headers are included for the Chromium presets
    and always match the chosen profile (platform + mobile flag), so a
    macOS/Android/custom identity never carries mismatched Windows hints.
    """
    h = {"User-Agent": user_agent(), "Accept-Language": "en-US,en;q=0.9"}
    m = _profile_meta()
    if m and m["chromium"]:
        h["sec-ch-ua"] = _CHROME_BRANDS
        h["sec-ch-ua-mobile"] = "?1" if m["mobile"] else "?0"
        h["sec-ch-ua-platform"] = f'"{m["platform"]}"'
    return h


def page_headers() -> dict:
    """Headers for HTML page fetches (a full browser navigation)."""
    h = api_headers()
    h["Accept"] = ("text/html,application/xhtml+xml,application/xml;q=0.9,"
                   "image/avif,image/webp,*/*;q=0.8")
    return h


def presets() -> list[dict]:
    """Preset list for the Settings UI / API: key, label, ua, mobile."""
    return [{"key": k, "label": v["label"], "ua": v["ua"], "mobile": v["mobile"]}
            for k, v in PROFILES.items()]
