"""FastAPI server: the local control panel.

A desktop-app workflow in your browser at 127.0.0.1 — nothing leaves your
machine. The app is a single long-running process; while it's open, the
scheduler thread implements "Disappearing Mode" (enabled rules re-run daily).
"""
from __future__ import annotations


import html
import ipaddress
import json
import os
import queue
import re
import socket
import sqlite3
from . import DEFAULT_PORT  # single defining port constant (v0.6.18)
import sys
import threading
import time
import uuid
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import wait as _futures_wait
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import httpx
import shlex
import shutil
import subprocess
from fastapi import Body, FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response, StreamingResponse
from starlette.background import BackgroundTask

from contextlib import asynccontextmanager

from . import __version__
from .archive import bundle_path, list_bundles, write_archive
from .profile_export import build_export, identity_queries, purge_profile_files
from .backup import DB_NAME as BACKUP_DB, build_backup, open_backup
from . import watches as _watches
from .brokers import BY_KEY, build_gdpr_mailto, catalog as broker_catalog, check_confirmations, submit_broker
from .filters import Filter
from .footprint import hibp_breaches, scan_identity, \
    matched_kind as _fp_matched_kind, matched_label as _fp_matched_label
from .hygiene import EXPOSURE, archive_plan, build_mailto
from .network import PROBE_WARNINGS, _arp_table, detect_network, has_scapy, oui_count, refresh_oui, scan as net_scan
from . import adults as _adults
from . import wallets as _wallets
from . import devinfo as _devinfo
from . import browser as _browser
from .platforms import REGISTRY
from . import handoff
from .webflow import WebFlowConnector
from .platforms.base import (is_rate_limited, note_rate_limited, note_success,
                             retry_after_of, throttle_wait)
from .storage import Store, _now as _ts, identity_entries, IDENTITY_ENTRY_FIELDS

# E9: in-app log capture — a line tee on stdout/stderr so everything the process
# writes (startup notices, job failures, probe warnings, uvicorn logs,
# tracebacks) also lands in a ring buffer the Settings > Logs tab tails live.
# Console behaviour is unchanged; installed once per process.
LOG_BUFFER: deque[str] = deque(maxlen=2000)
_LOG_PENDING = {"out": "", "err": ""}


class _LineTee:
    def __init__(self, real, which):
        self._real, self._which = real, which

    def write(self, s):
        n = self._real.write(s)
        if s:
            pend = _LOG_PENDING[self._which] + s
            while "\n" in pend:
                line, pend = pend.split("\n", 1)
                LOG_BUFFER.append(line)
            _LOG_PENDING[self._which] = pend
        return n

    def flush(self):
        try:
            self._real.flush()
        except Exception:  # noqa: BLE001 — the tee must never break the console
            pass

    def isatty(self):
        try:
            return self._real.isatty()
        except Exception:  # noqa: BLE001
            return False

    def __getattr__(self, name):  # encoding, buffer, etc. delegate to the real stream
        return getattr(self._real, name)


if not isinstance(sys.stdout, _LineTee):  # idempotent across test re-imports
    sys.stdout = _LineTee(sys.stdout, "out")
    sys.stderr = _LineTee(sys.stderr, "err")

def _resolve_data_dir() -> Path:
    """Data dir: $LTHEAN_DATA_DIR, else ./lethean-data."""
    env = os.environ.get("LTHEAN_DATA_DIR")
    d = Path(env) if env else Path("lethean-data")
    d.mkdir(parents=True, exist_ok=True)
    return d


DATA_DIR = _resolve_data_dir()
ARCHIVE_DIR = DATA_DIR / "archive"

@asynccontextmanager
async def _lifespan(_app):
    """E3 on startup: recover orphaned jobs. S6: on graceful shutdown
    (SIGTERM/SIGINT handled by uvicorn), seal the database and wipe the
    plaintext work copy. run.py's atexit hook stays as the final net; SIGKILL /
    power loss is documented residual risk (S6)."""
    # E3: a job row still 'running' after (re)start belongs to a dead process
    # (crash, restart, or shutdown mid-job) — mark it 'interrupted' instead of
    # showing phantom progress forever. Sealed-and-locked (Tier-2 at boot):
    # nothing is readable yet, so this is a no-op here; the unlock endpoint
    # reconciles again once the plaintext is back.
    try:
        n = store.reconcile_orphan_jobs()
        if n:
            print(f"[startup] {n} orphaned job(s) marked 'interrupted' "
                  "(previous run did not finish)")
        tz = store.normalize_legacy_ts()  # Q1: legacy Z timestamps -> canonical +00:00
        if tz:
            print(f"[startup] {tz} legacy timestamp(s) normalized to ISO-UTC")
        nm = _migrate_net_archive_names()  # N3: scan-…+0000.json -> canonical dashed-Z
        if nm:
            print(f"[startup] {nm} network archive file(s) renamed to the canonical "
                  "scan-YYYY-MM-DDTHHMMSSZ.json form (N3)")
        _apply_netid()  # v0.4.34: saved Web identity in effect from the first request
        # (Tier-2 DBs boot locked — the unlock hook applies it again then)
    except Exception as e:  # noqa: BLE001 — best effort on startup
        print(f"[startup] orphan-job reconciliation failed: {e}")
    yield
    # Roadmap #5/#1: close any live watch windows so no visible browser outlives us.
    _watches.cleanup()
    try:
        if store.is_unlocked():
            store.lock()
    except Exception as e:  # noqa: BLE001 — best effort on shutdown
        print(f"[shutdown] auto-lock failed: {e}")


def _migrate_net_archive_names() -> int:
    """N3 one-time repair: archives written between v0.4.10 and v0.4.18 were
    named from the +00:00 isoformat stamp (scan-…+0000.json) and therefore
    never matched the readers' strict dashed-Z pattern — they listed but
    404'd on open, and the delete endpoint rejected them. Rename each to the
    canonical form parsed from its own 'at' field (N2 lesson: accept both
    stamp formats); on any parse failure, fall back to the timestamp embedded
    in the filename. Collisions (same second) get a numeric suffix."""
    if not NET_ARCHIVE_DIR.exists():
        return 0
    bad = re.compile(r"scan-(\d{4})-(\d{2})-(\d{2})T(\d{2})(\d{2})(\d{2})\+0000\.json$")
    renamed = 0
    for p in sorted(NET_ARCHIVE_DIR.glob("scan-*+0000.json")):
        m = bad.fullmatch(p.name)
        if not m:
            continue
        dt = None
        try:
            at = json.loads(p.read_text()).get("at", "")
            if at:
                dt = datetime.fromtimestamp(_utc_epoch(at), tz=timezone.utc)
        except Exception:  # noqa: BLE001 — fall back to the filename stamp
            dt = None
        if dt is None:
            try:
                dt = datetime(int(m.group(1)), int(m.group(2)), int(m.group(3)),
                              int(m.group(4)), int(m.group(5)), int(m.group(6)),
                              tzinfo=timezone.utc)
            except ValueError:
                continue
        target = NET_ARCHIVE_DIR / ("scan-" + dt.strftime("%Y-%m-%dT%H%M%SZ") + ".json")
        k = 1
        while target.exists():
            target = NET_ARCHIVE_DIR / ("scan-" + dt.strftime("%Y-%m-%dT%H%M%SZ")
                                        + f"-{k}.json")
            k += 1
        try:
            p.rename(target)
            renamed += 1
        except OSError:  # noqa: BLE001 — another process won the race; fine
            pass
    return renamed


app = FastAPI(title="Lethean", lifespan=_lifespan)

# Round 46: in-app-size screenshot copies for the Quick start & FAQ page
# (docs/screenshots/inapp, produced by the sanitized-fixture capture
# pipeline). check_dir=False keeps imports alive on a fresh clone before
# the first capture run; the route 404s until the copies exist.
from fastapi.staticfiles import StaticFiles  # noqa: E402
_SHOTS_DIR = (Path(__file__).resolve().parent.parent / "docs"
              / "screenshots" / "inapp")
app.mount("/shots", StaticFiles(directory=str(_SHOTS_DIR), check_dir=False),
          name="shots")


def _make_store() -> "Store":
    """Build the module-level store. Indirected so the constructor never runs
    at import time (see LTHEAN_TEST_IMPORT below).

    WHY: constructing a Store unseals the DB and REPLACES the plaintext work
    copy (.live.db) for that data dir. Importing this module therefore has
    side effects on disk — harmless for `python run.py`, destructive for a
    test harness that imports lethean.server and then swaps in its own
    throwaway store: the import has already rewritten the REAL data dir's work
    copy out from under the running server, whose shared SQLite connection now
    points at a deleted inode. Every later write fails with
    'attempt to write a readonly database' (the 500 the first-run wizard hit).
    """
    return Store(DATA_DIR / "lethean.db")


# Test harnesses set LTHEAN_TEST_IMPORT=1 and assign srv.store themselves;
# they must never touch the real data dir just by importing this module.
if os.environ.get("LTHEAN_TEST_IMPORT") == "1":
    store = None  # type: ignore[assignment] — harnesses replace it immediately
else:
    store = _make_store()


@app.middleware("http")
async def profile_gate_guard(request: Request, call_next):
    """Hard gate (owner CONFIRMED 2026-12-22 — “Keep”): on a database that has
    never been used — only the seeded empty 'default' profile, zero user rows —
    every data API answers 409 and the UI shows the first-run wizard. The
    owner's words: “why expose what you aren't using”. Registered BEFORE
    db_lock_guard on purpose: a locked DB must surface the unlock card first
    (Starlette runs later-registered middleware first, so the later guard is
    the outer one — here that is the lock guard, hence this one goes above it).

    API-layer ONLY (locked constraint): fresh install, migrations, restore and
    the CLI keep working against a pristine database — the CLI keeps its
    explicit --profile contract. Exempt: the profile CRUD the wizard itself
    needs, plus app-shell plumbing that holds zero user data. Test hook:
    LTHEAN_NO_PROFILE_GATE=1 disables the gate for harnesses that test the API
    surface itself; the gate has its own regression (regression_onboard.py)."""
    p = request.url.path
    if (p.startswith("/api/") and request.method != "OPTIONS"
            and os.environ.get("LTHEAN_NO_PROFILE_GATE") != "1"):
        exempt = (p.startswith("/api/profiles") or p.startswith("/api/version")
                  or p.startswith("/api/i18n") or p.startswith("/api/platforms")
                  or p.startswith("/api/privacy") or p.startswith("/api/update")
                  or p.startswith("/api/dbcrypto"))
        if not exempt:
            try:
                gated = store.pristine()
            except Exception:  # noqa: BLE001  — a sealed+locked DB raises; let the lock guard answer
                gated = False
            if gated:
                return JSONResponse(
                    {"detail": "no profile yet — create your first profile to begin (first-run wizard)"},
                    status_code=409)
    return await call_next(request)


@app.middleware("http")
async def db_lock_guard(request: Request, call_next):
    """While the DB is encrypted-but-locked, every API call but the unlock
    endpoints answers 423 — the UI turns that into a full-screen unlock card."""
    p = request.url.path
    if (p.startswith("/api/") and not p.startswith("/api/dbcrypto")
            and request.method != "OPTIONS"):
        try:
            locked = store.crypto_enabled() and not store.is_unlocked()
        except OSError:
            locked = False
        if locked:
            return JSONResponse({"error": "database is locked"}, status_code=423)
    return await call_next(request)
# --- S1/S3 fix (2026-12-17): loopback-only Host allowlist + CSRF Origin check ---
_ALLOWED_HOSTS = {"127.0.0.1", "localhost", "::1", "[::1]"}


@app.middleware("http")
async def loopback_guard(request: Request, call_next):
    """S3: reject non-loopback Host headers (DNS-rebinding defense — a rebinding
    attack resolves an attacker domain to 127.0.0.1, but the browser then sends
    the attacker's Host). S1: for state-changing methods, reject cross-origin
    requests (CSRF defense). Browsers always send Origin on cross-origin fetches
    and on same-origin POSTs, so a missing Origin means a non-browser client
    (curl/CLI/tests) — allowed. Loopback-only per decision D1."""
    host = (request.headers.get("host") or "").split(":")[0].strip().lower()
    if host not in _ALLOWED_HOSTS:
        # Starlette's TestClient sends Host: testserver — admitted ONLY when the
        # test harness explicitly opts in (the battery sets the env var).
        # Never allow it otherwise: a rebinding attacker could register such a name.
        if host != "testserver" or os.environ.get("LTHEAN_ALLOW_TESTSERVER") != "1":
            return JSONResponse({"error": "forbidden host"}, status_code=403)
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        origin = request.headers.get("origin")
        if origin is not None:
            ohost = (origin.split("://", 1)[-1].split("/", 1)[0]
                     .split(":", 1)[0].strip().lower())
            if ohost not in _ALLOWED_HOSTS:
                return JSONResponse({"error": "cross-origin request rejected"},
                                    status_code=403)
        if request.headers.get("sec-fetch-site") == "cross-site":
            return JSONResponse({"error": "cross-site request rejected"},
                                status_code=403)
    return await call_next(request)


# --- Round 49: the activity audit trail (owner: “every action in the program
# should have a log… so the settings > log section shows it — as well as the
# account connectors”). Registered LAST of the guards, so it is the OUTERMOST
# layer and even requests the guards reject (403/423/409) land in the trail —
# a denied action is exactly the kind of thing a support log needs to show.
# Scope: state-changing methods only (POST/PUT/PATCH/DELETE on /api/*); reads
# are polled constantly and would drown the trail. What is recorded: method,
# route path (query string stripped — it can carry handles), outcome status
# and the profile. Never bodies: an audit trail that copies credentials would
# be a liability. BROWSER rows are written explicitly at every headed-window
# launch site (audit_browser below) — the window that pops up uninvited gets
# a timestamped answer instead of a mystery.
def _audit(prof: str, method: str, path: str, status: int):
    try:
        store.add_activity(prof, method, path, status)
    except Exception:  # noqa: BLE001 — the trail must never break the app
        pass


def audit_browser(prof: str, site: str, feature: str):
    """One audit row per headed-browser window launch. The path shape is
    /browser/<site>/<feature> so the per-connector Logs tab filter
    ("/<platform>/" in path) picks up connector-scoped windows, while windows
    that belong to no connector (broker keys, search engines, site keys with
    no connector) simply show in the global trail."""
    _audit(prof, "BROWSER", f"/browser/{site}/{feature}", 200)


@app.middleware("http")
async def activity_audit_guard(request: Request, call_next):
    p = request.url.path
    if (p.startswith("/api/") and request.method in ("POST", "PUT", "PATCH", "DELETE")
            and request.method != "OPTIONS"):
        prof = request.query_params.get("profile") or "default"
        resp = await call_next(request)
        _audit(prof, request.method, p, resp.status_code)
        return resp
    return await call_next(request)


CONNECTORS = dict(REGISTRY)  # name -> connector class; instances are per (platform, profile)
_status_cache: dict[tuple[str, str], tuple[float, dict]] = {}
PREVIEW_CAP_DEFAULT = 300
PREVIEW_CAP_MAX = 1500

# ------------------------------------------------------------- SSE plumbing (P5)
_SSE_KEEPALIVE_SECS = 15.0  # quiet this long -> emit a `: ping` comment frame
_SSE_HEADERS = {"Cache-Control": "no-store", "X-Accel-Buffering": "no"}


def _sse_gen(q: queue.Queue):
    """Shared SSE generator for the streaming-scan endpoints (P5 keep-alive).

    Scans can go quiet for minutes — slow platforms, progress only every 25th
    item — and while quiet the connection carries zero bytes, which reverse
    proxies (nginx's default proxy_read_timeout=60s, Cloudflare) and some
    browsers treat as a dead stream and drop. Emit SSE comment frames while
    idle so bytes always flow; EventSource and the UI's data:-only parser
    silently ignore comments. X-Accel-Buffering:no also tells nginx not to
    buffer the stream at all. The interval is a module global so tests can
    shorten it."""
    while True:
        try:
            ev = q.get(timeout=_SSE_KEEPALIVE_SECS)
        except queue.Empty:
            yield ": ping\n\n"
            continue
        yield f"data: {json.dumps(ev)}\n\n"
        if ev.get("type") in ("done", "error"):
            break


def _connector(name: str, profile: str = "default"):
    cls = CONNECTORS.get(name)
    if not cls:
        raise HTTPException(404, f"Unknown platform {name!r}")
    return cls(store, profile)


def _prof(profile: str | None, write: bool = False) -> str:
    """Validate a ?profile= query value against stored profiles.

    Reads keep the v1.4.4 implicit-default fallback (round 53): a profile-less
    request — curl, a deep link, the boot race before loadProfiles lands —
    answers instead of 404ing on databases whose only profile is a named one.

    WRITES are strict (owner incident 2027-01-01): a profile that
    does not exist — including a deleted 'default' — 404s, so nothing can ever
    resurrect a deleted profile. Before this split, the implicit-default
    exemption covered writes too, and profile-less test traffic silently
    recreated ghost config rows under the owner's deleted 'default'.
    """
    p = (profile or "default").strip().lower() or "default"
    if store.get_profile(p):
        return p
    if not write and p == "default":
        return p  # read-only implicit default (v1.4.4 ergonomics)
    raise HTTPException(404, f"Unknown profile {p!r}")


def _status(c) -> dict:
    now = time.time()
    key = (c.name, c.account)
    cached = _status_cache.get(key)
    if cached and now - cached[0] < 20:
        return cached[1]
    try:
        st = c.status()
    except Exception as e:  # noqa: BLE001
        st = {"authenticated": False, "who": "", "detail": str(e)[:200]}
    _status_cache[key] = (now, st)
    return st


def _invalidate(name: str, profile: str = "default"):
    _status_cache.pop((name, profile), None)


# --------------------------------------------------------------------------- UI
# no-store on the app shell: a long-lived browser tab (the app is often left open for
# days) must never serve a stale index.html after an upgrade — a stale shell once made
# a fixed UI bug look "still broken" (a scroll/sticky incident). The shell is ~200 KB
# served from localhost/LAN, so re-fetching is cheap.
@app.get("/")
def index() -> Response:
    return Response(
        content=(Path(__file__).parent / "ui" / "index.html").read_text(encoding="utf-8"),
        media_type="text/html; charset=utf-8",
        headers={"Cache-Control": "no-store"},
    )


# --------------------------------------------------------------------------- i18n
I18N_DIR = Path(__file__).parent / "ui" / "i18n"
I18N_NAMES = {  # native names for the picker (English default is implicit)
    "es": "Español", "de": "Deutsch", "fr": "Français", "pt": "Português (Brasil)",
    "ja": "日本語", "it": "Italiano", "pl": "Polski",
}


@app.get("/api/i18n")
def i18n_list():
    """Languages with a shipped catalog — the UI adds English itself."""
    out = []
    if I18N_DIR.is_dir():
        for f in sorted(I18N_DIR.glob("*.json")):
            out.append({"id": f.stem, "name": I18N_NAMES.get(f.stem, f.stem)})
    return out


@app.get("/i18n/{lang}.json")
def i18n_catalog(lang: str):
    if not re.fullmatch(r"[a-z]{2}(?:-[A-Za-z]+)?", lang):
        raise HTTPException(404, "unknown language")
    p = I18N_DIR / f"{lang}.json"
    if not p.is_file():
        raise HTTPException(404, "no catalog for this language")
    # no-store: same stale-shell reasoning as the index route (watch item W1)
    return JSONResponse(json.loads(p.read_text(encoding="utf-8")),
                        headers={"Cache-Control": "no-store"})


# ------------------------------------------------------------------- profiles
@app.get("/api/profiles")
def profiles_list():
    out = []
    for p in store.list_profiles():
        n = sum(1 for name in CONNECTORS if (store.get_config(name, p["name"]) or {}))
        out.append({**p, "connected_platforms": n,
                    # v0.4.38: the profile manager popup renders the per-profile
                    # adults toggle from this field
                    "adults_enabled": bool((store.get_config(ADULTS_KEY, p["name"]) or {}).get("enabled"))})
    return out


@app.post("/api/profiles")
def profiles_create(payload: dict):
    try:
        return store.create_profile((payload.get("name") or ""), (payload.get("label") or "").strip())
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.put("/api/profiles/{name}")
def profiles_rename(name: str, payload: dict):
    try:
        return store.rename_profile(name, (payload.get("label") or "").strip())
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.post("/api/profiles/{name}/export")
def profiles_export(name: str, payload: dict = Body(default={})):
    """E7 last-chance offline copy of ONE profile: navigable HTML + full-fidelity
    JSON + harvested bundles/media, as a plain .zip or — with a passphrase —
    a PQ-sealed .letheanz. Credentials ride only as vault-encrypted blobs; the
    browsable credentials page is generated for sealed exports and for plain
    ones only when include_credentials is ticked. Sealing costs a few seconds
    (PBKDF2-1M + ML-KEM-768), which is why this is a POST with a download."""
    prof = (name or "").strip().lower()
    if not store.get_profile(prof):
        raise HTTPException(404, f"Unknown profile {prof!r}")
    passphrase = (payload.get("passphrase") or "").strip() or None
    if passphrase and len(passphrase) < 8:  # S7-min
        raise HTTPException(400, "choose a passphrase of at least 8 characters")
    try:
        path, manifest = build_export(
            store, DATA_DIR, prof,
            passphrase=passphrase,
            include_credentials=bool(payload.get("include_credentials")),
            include_media=bool(payload.get("include_media", True)),
        )
    except ValueError as e:
        raise HTTPException(400, str(e))

    def cleanup(p: Path = path):
        try:
            p.unlink()
        except OSError:
            pass
        shutil.rmtree(p.parent, ignore_errors=True)

    ext = ".letheanz" if passphrase else ".zip"
    fname = f"lethean-profile-{prof}-{time.strftime('%Y%m%d-%H%M')}{ext}"
    return FileResponse(path, filename=fname, media_type="application/octet-stream",
                        background=BackgroundTask(cleanup),
                        headers={"X-Export-Counts": json.dumps(manifest.get("counts", {}))})


@app.delete("/api/profiles/{name}")
def profiles_delete(name: str):
    """B3 FULL DELETE (decision D2): nothing profile-related remains —
    DB rows (config/items/jobs/history/runs/profiles + footprint rows owned by
    this profile, plus legacy 'default'-filed rows matched by its identity
    queries — B4) AND every archive bundle + media file attributable to the
    profile's jobs. Offer the E7 offline export first — the UI does; this
    endpoint does not require it."""
    prof = (name or "").strip().lower()
    if not store.get_profile(prof):
        raise HTTPException(404, f"Unknown profile {prof!r}")
    # job ids must be read BEFORE the jobs rows go away (bundle attribution)
    job_ids = store.job_ids(prof)
    queries = identity_queries(_identity(prof))
    purged = purge_profile_files(ARCHIVE_DIR, job_ids)
    try:
        counts = store.delete_profile(prof, footprint_queries=queries)
    except ValueError as e:
        raise HTTPException(400, str(e))
    counts["bundles"] = purged["bundles"]
    counts["bundle_files"] = purged["files"]
    counts["bundle_bytes"] = purged["bytes"]
    # drop cached connector status for the gone profile
    for key in [k for k in _status_cache if k[1] == prof]:
        _status_cache.pop(key, None)
    return {"ok": True, "deleted": counts}


# ------------------------------------------------------------------- platforms
# P3: worker pool for the /api/platforms status fan-out. A fresh pool per
# request keeps threads from idling for the process lifetime; the 20 s status
# cache means repeat calls barely touch it. 16 I/O-bound workers is the top
# of the review's 8-16 range.
#
# Round 58 (status fan-out budget): the pool alone never bounded wall clock —
# one configured connector hanging to its 20–30 s httpx timeout held the whole
# response (and with it the UI's Accounts view) for as many waves as it took;
# the screenshot captures hit 90 s+ stalls and had to intercept the endpoint.
# Now the fan-out waits at most _STATUS_BUDGET_S, and every connector lands in
# exactly one lane:
#   * fresh cache hit (< _STATUS_FRESH_S)   -> answered instantly, no network
#   * probe finished inside the budget      -> real status
#   * probe still running at the budget     -> last-known status when it is
#     within _STATUS_STALE_MAX_S (stale-while-revalidate), else an honest
#     "checking…" placeholder. The probe keeps running OFF-request
#     (shutdown(wait=False)) and warms the cache when it lands; the UI
#     re-fetches itself a couple of times so the list fills itself in.
#   * probe already in flight (an earlier
#     request's straggler)                  -> never re-probed: the _probing
#     set dedupes, so a throttled site can't be hammered by repeated
#     /api/platforms calls (the capture-log stall class).
_P3_WORKERS = 16
_STATUS_FRESH_S = 20.0        # cache window: a probe younger than this is trusted
_STATUS_STALE_MAX_S = 300.0   # staleness cap: older last-known -> "checking…"
try:
    _STATUS_BUDGET_S = max(0.0, float(os.environ.get("LTHEAN_STATUS_BUDGET", "") or 6))
except ValueError:
    _STATUS_BUDGET_S = 6.0
_STATUS_CHECKING = {"authenticated": False, "who": "",
                    "detail": "checking… (slow site)"}
_probe_lock = threading.Lock()
_probing: set[tuple[str, str]] = set()  # (name, account) keys with a live probe


@app.get("/api/platforms")
def platforms(profile: str = "default"):
    prof = _prof(profile)
    # (cls, instance) pairs in CONNECTORS order — the class is kept so the
    # needs_authorize / has_device_flow flags stay exact after the fan-out.
    pairs = [(cls, cls(store, prof)) for _, cls in CONNECTORS.items()]
    now = time.time()
    statuses: list[dict | None] = [None] * len(pairs)
    # Pass 1: fresh cache answers need no network at all.
    need: list[int] = []
    for i, (cls, c) in enumerate(pairs):
        cached = _status_cache.get((c.name, c.account))
        if cached and now - cached[0] < _STATUS_FRESH_S:
            statuses[i] = cached[1]
        else:
            need.append(i)
    # Pass 2: probe the misses in parallel, bounded by the budget. Connectors
    # are independent (each opens its own httpx client) and every store call
    # is serialized on the store lock with check_same_thread=False (the
    # job/scheduler threads already relied on this), so fanning out is safe.
    # _status already swallows connector errors into {"authenticated": False,
    # ...}, so no future raises here.
    if need:
        ex = ThreadPoolExecutor(max_workers=_P3_WORKERS, thread_name_prefix="pstat")
        try:
            futs: dict = {}
            degraded: list[int] = []  # served without a fresh probe
            for i in need:
                c = pairs[i][1]
                key = (c.name, c.account)
                with _probe_lock:
                    in_flight = key in _probing
                    if not in_flight:
                        _probing.add(key)
                if in_flight:
                    degraded.append(i)  # a straggler is already probing it
                    continue

                def _probe_and_release(c=c, key=key):
                    try:
                        return _status(c)
                    finally:
                        with _probe_lock:
                            _probing.discard(key)

                futs[ex.submit(_probe_and_release)] = (i, key)
            done, not_done = _futures_wait(futs, timeout=_STATUS_BUDGET_S)
            for fut in done:
                statuses[futs[fut][0]] = fut.result()
            for fut in not_done:
                degraded.append(futs[fut][0])
            for i in degraded:
                cached = _status_cache.get((pairs[i][1].name, pairs[i][1].account))
                if cached and now - cached[0] < _STATUS_STALE_MAX_S:
                    statuses[i] = cached[1]      # stale-while-revalidate
                else:
                    statuses[i] = dict(_STATUS_CHECKING)
        finally:
            # Stragglers keep running off-request (each bounded by the
            # connector's own httpx timeout) and warm _status_cache when they
            # land — the response never waits for them.
            ex.shutdown(wait=False)
    # Pass 3: response build stays on the caller thread — the item_counts reads
    # are local SQLite, negligible next to network I/O, and keeping them serial
    # preserves the exact name<->counts alignment of the old loop.
    out = []
    for (cls, c), st in zip(pairs, statuses):
        out.append(
            {
                "name": c.name,
                "display_name": c.display_name,
                "kinds": c.kinds,
                "supports_edit": c.supports_edit,
                "edit_kinds": c.edit_kinds,
                "login_hint": c.login_hint,
                "auth_fields": c.auth_fields,
                "webflow": issubclass(cls, WebFlowConnector),
                # round 25: handoff is offered for exactly the cookie-auth
                # connectors — webflow ones via account_url, legacy ones via
                # handoff_url. The UI button keys off this flag.
                "handoff": bool(hasattr(cls, "account_url")
                                or getattr(cls, "handoff_url", "")
                                or getattr(cls, "door", {})),
                "handoff_mode": (getattr(cls, "door", {}) or {}).get("mode",
                                                                      "cookies"),
                "needs_authorize": hasattr(cls, "auth_url"),
                "has_device_flow": hasattr(cls, "start_device_flow"),
                "status": st,
                "counts": store.item_counts(c.name, prof),
            }
        )
    return out


# ------------------------------------------------------------------ handoff
# Visible-browser handoff sessions (owner-approved 2026-12-24, round 23): the
# owner passes a challenge/login wall themselves in a real window, we harvest
# the cookies and the headless flow continues. See lethean/handoff.py.
@app.post("/api/handoff/start")
def handoff_start(body: dict = Body(...)):
    name = str(body.get("platform") or "")
    prof = _prof(body.get("profile") or "default", write=True)
    c = _connector(name, prof)
    # Round 25: webflow connectors hand off at their account page; the legacy
    # cookie-auth connectors hand off at their declared handoff_url (the login
    # wall the owner passes themselves). Token/OAuth connectors declare neither
    # and are refused — there is no cookie for handoff to harvest there.
    door = getattr(c, "door", {}) or {}
    url = (c.account_url() if hasattr(c, "account_url")
           else str(getattr(c, "handoff_url", "") or ""))
    if not url:  # round 45: session doors — the login wall the door opens
        url = str(door.get("url", ""))
    if not url:
        raise HTTPException(400, "handoff is for session connectors "
                                 "(webflow account_url, handoff_url or a door)")
    if bool(body.get("headed", True)):
        audit_browser(prof, name, "handoff")  # round 49: window audit trail
    return handoff.start(name, url, headed=bool(body.get("headed", True)),
                         mode=door.get("mode", "cookies"), spec=door)


@app.get("/api/handoff/{sid}")
def handoff_status(sid: str):
    s = handoff.get(sid)
    if not s:
        raise HTTPException(404, "no such handoff session")
    return {"id": sid, "status": s.get("status"), "ready": bool(s.get("ready")),
            "detail": s.get("detail", ""), "headed": bool(s.get("headed"))}


@app.post("/api/handoff/{sid}/harvest")
def handoff_harvest(sid: str, body: dict = Body(...)):
    s = handoff.get(sid)
    if not s:
        raise HTTPException(404, "no such handoff session")
    name, prof = s.get("platform"), _prof(body.get("profile") or "default", write=True)
    try:
        payload = handoff.harvest(sid)
    except RuntimeError as e:
        raise HTTPException(409, str(e))
    cfg = store.get_config(name, prof) or {}
    saved = 0
    if "field" in payload:  # full cookie header into one field
        cfg[payload["field"]] = payload["value"]
        saved = 1
    for k, v in (payload.get("fields") or {}).items():  # named cookies / LS keys
        cfg[k] = v
        saved += 1
    c = _connector(name, prof)
    cfg.update((getattr(c, "door", {}) or {}).get("defaults") or {})
    store.set_config(name, cfg, prof)
    handoff.close(sid, "saved")
    # never echo the secrets back — only how many fields made it in
    return {"status": "saved", "saved": saved}


@app.post("/api/handoff/{sid}/cancel")
def handoff_cancel(sid: str):
    if not handoff.get(sid):
        raise HTTPException(404, "no such handoff session")
    handoff.close(sid, "cancelled")
    return {"status": "cancelled"}


# ------------------------------------------------------------------ network scanner
NET_KEY = "__network"
NET_ARCHIVE_DIR = DATA_DIR / "network" / "scans"


# ------------------------------------------------- consent-first system inspection
# (2026-12-20, owner policy) The whole app is permission-first: NOTHING inspects
# this machine — no interface/DNS/Wi-Fi probes, no LAN sweeps, no scheduled
# scans — until the owner explicitly enables it in Settings → Privacy & consent.
# Both switches default to OFF (a fresh DB has no __privacy row at all, which
# reads as OFF). Enforcement is SERVER-side, not just UI-side: the gated
# endpoints raise 403 and the scheduler skips the network section, so a stale
# tab, a bookmarked URL or a scripted call cannot trigger a system probe.
# Stored machine-wide (profile 'global') on purpose: consent is about THIS
# machine, and backups deliberately do not carry it — restoring a backup on a
# new machine starts un-consented, same as a fresh install.
PRIV_KEY = "__privacy"
PRIV_KEYS = ("device_probe", "lan_scan")


def _privacy_state() -> dict:
    cfg = store.get_config(PRIV_KEY, "global") or {}
    return {k: bool(cfg.get(k)) for k in PRIV_KEYS}


def _require_consent(kind: str) -> None:
    if not _privacy_state()[kind]:
        raise HTTPException(403, "consent required — enable the feature in Settings → Privacy & consent")


@app.get("/api/privacy")
def privacy_get():
    """Read the two consent switches. Never gated — the UI needs this to know
    whether to render the consent cards at all."""
    return _privacy_state()


@app.post("/api/privacy")
def privacy_set(payload: dict | None = Body(default=None)):
    payload = payload or {}
    cfg = store.get_config(PRIV_KEY, "global") or {}
    for k in PRIV_KEYS:
        if k in payload:
            cfg[k] = bool(payload[k])
    store.set_config(PRIV_KEY, cfg, "global")
    return _privacy_state()


# ------------------------------------------------- web identity / User-Agent (v0.4.34)
# Machine-wide (profile 'global'): the outbound browser identity is a property
# of this app+machine, not of a person — a family profile sharing the machine
# shares the fingerprint. Stored like consent (survives restarts, NOT backups:
# a restore on a new machine re-picks its identity).
NETID_KEY = "__netid"


def _netid_saved() -> dict:
    cfg = store.get_config(NETID_KEY, "global") or {}
    return {"profile": str(cfg.get("profile") or ""), "custom": str(cfg.get("custom") or "")}


def _apply_netid() -> None:
    """Push the saved identity into browser.py (startup, unlock, every save)."""
    s = _netid_saved()
    _browser.set_identity(profile=s["profile"] or None, custom=s["custom"] or None)


def _outbound_ua() -> str:
    """Every outbound request must carry the browser identity the USER picked
    in Settings -> Appearance (netid picker / custom UA), never a program
    identity like "Lethean/0.6.2" — that reads as an automated scraper and
    gets blocked. browser.user_agent() resolves picker > env > default
    preset, so this is always a real desktop browser string."""
    try:
        return _browser.user_agent()
    except Exception:
        return _browser.PROFILES[_browser._DEFAULT]["ua"]


@app.get("/api/netid")
def netid_get():
    s = _netid_saved()
    return {**s, "profiles": _browser.presets(), "identity": _browser.current_identity()}


@app.put("/api/netid")
def netid_put(payload: dict | None = Body(default=None)):
    payload = payload or {}
    profile = str(payload.get("profile") or "").strip()
    custom = str(payload.get("custom") or "").strip()
    if custom:
        if len(custom) > 300 or any(ord(ch) < 32 for ch in custom):
            raise HTTPException(400, "custom User-Agent must be 1–300 printable characters")
        profile = ""  # custom wins; never store both
    elif profile and not _browser.is_known_profile(profile):
        raise HTTPException(400, "unknown profile — pick one from the list")
    profile = _browser.canonical_profile(profile) if profile else ""  # aliases -> canonical key
    store.set_config(NETID_KEY, {"profile": profile, "custom": custom}, "global")
    _apply_netid()
    return {**_netid_saved(), "identity": _browser.current_identity()}


# ------------------------------------------------- auto-run on OS login (v0.4.42)
# Machine setting (profile 'global', like privacy consent): WHEN the server
# starts is a property of this machine, not of a person. The artifact itself is
# a plain inspectable file managed by lethean/autostart.py — this section is
# only the API surface + the saved preference (mode, open-browser).
AUTOSTART_KEY = "__autostart"


def _autostart_saved() -> dict:
    cfg = store.get_config(AUTOSTART_KEY, "global") or {}
    return {"mode": str(cfg.get("mode") or ""), "open_browser": bool(cfg.get("open_browser"))}


@app.get("/api/autostart")
def autostart_get():
    """Honest status: which artifact exists (if any), what it runs, and what
    this platform supports. Pure file reads — no daemons probed, no consent
    gate (nothing is inspected; the OS decides what starts at login)."""
    from . import autostart
    st = autostart.status(data_dir=DATA_DIR)
    st["saved"] = _autostart_saved()
    return st


@app.put("/api/autostart")
def autostart_put(payload: dict | None = Body(default=None)):
    """Enable + configure: write the platform artifact for the chosen mode and
    save the preference. Never starts the server (a second instance would hit
    the B21 lock and exit — stated in the UI). ValueError -> 400."""
    from . import autostart
    payload = payload or {}
    mode = str(payload.get("mode") or "").strip() or None
    open_browser = payload.get("open_browser")
    open_browser = None if open_browser is None else bool(open_browser)
    try:
        st = autostart.enable(mode=mode, open_browser=open_browser,
                              data_dir=DATA_DIR, saved=_autostart_saved())
    except ValueError as e:
        raise HTTPException(400, str(e))
    store.set_config(AUTOSTART_KEY, {"mode": st["saved"]["mode"],
                                     "open_browser": st["saved"]["open_browser"]}, "global")
    return st


@app.delete("/api/autostart")
def autostart_delete():
    """Disable: remove this platform's artifact(s). The saved preference stays
    (re-enabling is one click); the OS file is gone either way — that IS the
    status, per the owner's inspectability rule."""
    from . import autostart
    return autostart.disable(data_dir=DATA_DIR)


def _save_net_archive(res: dict, ts: str) -> str:
    """N3: the filename must ALWAYS be the canonical scan-YYYY-MM-DDTHHMMSSZ.json
    the reader/list endpoints match. Baseline built it from a Z-suffixed gmtime
    stamp; Q1 switched the call sites to _now()'s '+00:00' isoformat, so since
    v0.4.10 every written archive was named 'scan-…+0000.json' — invisible to
    GET /api/network/scans and un-openable via the read endpoint. Parse the
    stamp (either format, N2 lesson) and format the name deterministically."""
    NET_ARCHIVE_DIR.mkdir(parents=True, exist_ok=True)
    try:
        dt = datetime.fromtimestamp(_utc_epoch(ts), tz=timezone.utc)
    except (ValueError, OSError, OverflowError):
        dt = datetime.now(timezone.utc)
    fname = "scan-" + dt.strftime("%Y-%m-%dT%H%M%SZ") + ".json"
    (NET_ARCHIVE_DIR / fname).write_text(json.dumps({"at": ts, **res}, indent=1))
    return fname


@app.get("/api/network")
def network_status(profile: str = "default"):
    prof = _prof(profile)
    cfg = store.get_config(NET_KEY, prof) or {}
    run = store.get_run(NET_KEY, rule_key="scan", profile=prof)
    online = set(cfg.get("last_macs", []))
    devices = []
    for d in store.net_devices():
        row = dict(d)
        row["online"] = d["mac"] in online
        devices.append(row)
    devices.sort(key=lambda d: (not d["online"], _ip_key(d["ip"])))
    # Consent gate: live network detection runs OS probes — only with lan_scan
    # consent. Without it the page falls back to the last known network name
    # (pure DB read, no system call) so history still renders.
    if _privacy_state()["lan_scan"]:
        try:
            detected = str(detect_network())
        except Exception:
            detected = cfg.get("last_network", "")
    else:
        detected = cfg.get("last_network", "")
    return {"network": cfg.get("last_network") or detected,
            "has_scapy": has_scapy(),
            "oui_entries": oui_count(),
            "devices": devices,
            "last_scan": (run or {}).get("last_run_at"),
            "schedule": {"enabled": bool(cfg.get("enabled")),
                         "cadence_h": int(cfg.get("cadence_h", 24)),
                         "archive": bool(cfg.get("archive")),
                         "stealth": bool(cfg.get("stealth"))}}  # Round 55


@app.post("/api/network/scan")
def network_scan(payload: dict | None = Body(default=None), profile: str = "default"):
    _require_consent("lan_scan")
    prof = _prof(profile, write=True)
    payload = payload or {}
    try:
        res = net_scan(subnet=payload.get("subnet"), want_mdns=True)
    except Exception as e:  # noqa: BLE001
        raise HTTPException(400, f"scan failed: {e}")
    new = store.upsert_net_devices(res["devices"])
    ts = _ts()
    cfg = store.get_config(NET_KEY, prof) or {}
    # E12: gateway-MAC history — a router MAC that changes between scans is the
    # classic ARP-spoofing/MITM signature. Best effort: only flagged when the
    # ARP table resolves the gateway both times. Also tag randomized (private)
    # MACs on every device row for the UI chip.
    gw_alert = None
    try:
        arp = dict(_arp_table())
        hist = dict(cfg.get("gw_mac") or {})
        for ip in _devinfo.default_gateways():
            mac = arp.get(ip)
            if not mac:
                continue
            prev = hist.get(ip)
            if prev and prev != mac:
                gw_alert = {"ip": ip, "was": prev, "now": mac}
            hist[ip] = mac
        cfg["gw_mac"] = hist
        for d in res["devices"]:
            d["mac_randomized"] = _devinfo.mac_is_randomized(d.get("mac", ""))
    except Exception:  # noqa: BLE001 — the alarm is a bonus, never fatal
        pass
    res["gateway_alert"] = gw_alert
    # Round 55 batch 1 item 2: MAC-rotation detection — same IP + new MAC = private-address rotation.
    # Compare this scan's devices against the previous scan's (stored in cfg['last_devices']).
    prev_devices = cfg.get("last_devices") or []
    prev_by_ip = {d["ip"]: d["mac"] for d in prev_devices if d.get("ip")}
    for d in res["devices"]:
        ip, mac = d.get("ip", ""), d.get("mac", "")
        if ip and ip in prev_by_ip and prev_by_ip[ip] and prev_by_ip[ip] != mac:
            d["mac_rotated"] = True  # flag for UI chip
    cfg["last_devices"] = [{"ip": d.get("ip", ""), "mac": d.get("mac", "")} for d in res["devices"]]
    cfg["last_macs"] = [d["mac"] for d in res["devices"]]
    cfg["last_network"] = res["network"]
    store.set_config(NET_KEY, cfg, prof)
    if payload.get("archive") or cfg.get("archive"):
        _save_net_archive(res, ts)
    store.set_run(NET_KEY, ts, None, rule_key="scan", profile=prof)
    return {**res, "new_devices": new}


@app.post("/api/network/device")
def network_device(payload: dict | None = Body(default=None)):
    """User label / note for a device (machine-wide, not per profile)."""
    payload = payload or {}
    mac = (payload.get("mac") or "").strip().lower().replace("-", ":")
    if not re.fullmatch(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}", mac):
        raise HTTPException(400, "bad MAC address")
    row = store.set_net_device_meta(mac, (payload.get("label") or "").strip(),
                                    (payload.get("note") or "").strip())
    if row is None:
        raise HTTPException(404, "unknown device — run a scan first")
    return {"ok": True, "device": row}


@app.post("/api/network/schedule")
def network_schedule(payload: dict | None = Body(default=None), profile: str = "default"):
    prof = _prof(profile, write=True)
    payload = payload or {}
    cfg = store.get_config(NET_KEY, prof) or {}
    cfg["enabled"] = bool(payload.get("enabled"))
    try:
        cfg["cadence_h"] = max(1, int(payload.get("cadence_h", 24)))
    except (TypeError, ValueError):
        cfg["cadence_h"] = 24
    cfg["archive"] = bool(payload.get("archive"))
    cfg["stealth"] = bool(payload.get("stealth"))  # Round 55: pause scheduled sweeps
    store.set_config(NET_KEY, cfg, prof)
    return {"ok": True}


@app.post("/api/network/oui-refresh")
def network_oui_refresh():
    try:
        n = refresh_oui()
    except Exception as e:  # noqa: BLE001
        raise HTTPException(502, f"OUI download failed: {e}")
    return {"ok": True, "entries": n}



@app.get("/api/network/scan-diff")
def network_scan_diff():
    """Roadmap #4 (v0.4.27): what CHANGED between the last two scans?

    Compares the archived snapshots (newest two) when archiving is on, else
    falls back to the live device registry + last_macs (first-seen == last-seen
    means 'appeared in the most recent scan only'; seen_count with an empty
    last ip is not a thing here — absence is tracked via the archive or the
    last_macs list). Pure DB/file reads: no system calls, no consent gate
    beyond what the page already requires."""
    snaps = []
    if NET_ARCHIVE_DIR.exists():
        for p in sorted(NET_ARCHIVE_DIR.glob("scan-*.json"), reverse=True)[:2]:
            try:
                snaps.append(json.loads(p.read_text()))
            except Exception:  # noqa: BLE001
                continue
    if len(snaps) >= 2:
        new_s, old_s = snaps[0], snaps[1]
        by_mac_old = {d["mac"]: d for d in old_s.get("devices", [])}
        by_mac_new = {d["mac"]: d for d in new_s.get("devices", [])}
    else:
        # fallback: registry rows keyed by presence in the latest scan's mac list
        new_s = old_s = {}  # no snapshot timestamps in registry mode — the UI shows 'registry'
        cfg = store.get_config(NET_KEY, "default") or {}
        last = set(cfg.get("last_macs", []))
        by_mac_new, by_mac_old = {}, {}
        for d in store.net_devices():
            row = {"mac": d["mac"], "ip": d["ip"], "vendor": d["vendor"],
                   "hostname": d["hostname"], "first_seen": d["first_seen"], "last_seen": d["last_seen"],
                   "seen_count": d["seen_count"]}
            if d["mac"] in last or d["seen_count"] <= 1:
                by_mac_new[d["mac"]] = row
            else:
                by_mac_old[d["mac"]] = row
    added = []
    for mac, d in by_mac_new.items():
        if mac not in by_mac_old:
            added.append({"mac": mac, "ip": d.get("ip", ""), "vendor": d.get("vendor", ""),
                          "hostname": d.get("hostname", ""), "first_seen": d.get("first_seen", "")})
    gone = []
    for mac, d in by_mac_old.items():
        if mac not in by_mac_new:
            gone.append({"mac": mac, "ip": d.get("ip", ""), "vendor": d.get("vendor", ""),
                         "hostname": d.get("hostname", ""), "last_seen": d.get("last_seen", "")})
    changed = []
    for mac in by_mac_new.keys() & by_mac_old.keys():
        a, b = by_mac_old[mac], by_mac_new[mac]
        if a.get("ip") != b.get("ip"):
            changed.append({"mac": mac, "ip_was": a.get("ip", ""), "ip_now": b.get("ip", ""),
                            "vendor": b.get("vendor", ""), "hostname": b.get("hostname", "")})
    return {"ok": True,
            "basis": "archives" if len(snaps) >= 2 else "registry",
            "new_at": new_s.get("at", ""), "old_at": old_s.get("at", ""),
            "added": added, "gone": gone, "ip_changed": changed}


@app.get("/api/network/scans")
def network_scans_list():
    if not NET_ARCHIVE_DIR.exists():
        return []
    out = []
    for p in sorted(NET_ARCHIVE_DIR.glob("scan-*.json"), reverse=True):
        try:
            data = json.loads(p.read_text())
        except Exception:  # noqa: BLE001
            continue
        out.append({"file": p.name, "at": data.get("at", ""),
                    "network": data.get("network", ""), "devices": len(data.get("devices", []))})
    return out


@app.get("/api/network/scan/{fname}")
def network_scan_file(fname: str):
    if not re.fullmatch(r"scan-\d{4}-\d{2}-\d{2}T\d{6}Z\.json", fname or ""):
        raise HTTPException(404, "unknown scan file")
    p = NET_ARCHIVE_DIR / fname
    if not p.exists():
        raise HTTPException(404, "unknown scan file")
    return json.loads(p.read_text())


@app.post("/api/network/scan-delete")
def network_scan_delete(payload: dict | None = Body(default=None)):
    """Delete archived network scans by exact filename (all or a subset).

    Archived scans are disposable snapshots (the roadmap says so) — no
    type-to-confirm, but every deletion is reported honestly. The filename
    pattern is the same strict one the read endpoint enforces, so nothing
    outside NET_ARCHIVE_DIR can ever be touched."""
    files = (payload or {}).get("files")
    if not isinstance(files, list) or not files:
        raise HTTPException(400, "files: non-empty list of scan filenames")
    deleted, bad = [], []
    for f in files:
        if not isinstance(f, str) or not re.fullmatch(r"scan-\d{4}-\d{2}-\d{2}T\d{6}Z\.json", f):
            bad.append(str(f)[:60])
            continue
        p = NET_ARCHIVE_DIR / f
        try:
            p.unlink()
            deleted.append(f)
        except FileNotFoundError:
            pass  # already gone — the honest outcome is the same
        except OSError as e:  # noqa: BLE001
            bad.append(f"{f} ({e})")
    return {"ok": True, "deleted": deleted, "rejected": bad}


# ------------------------------------------------------------- E12: this-device, elevation, egress
# (2026-12-20) "This device" card + Tier-1 security views. Everything is local
# except /api/network/public-ip, which is opt-in behind an explicit confirm.

_ELEV_PENDING: dict[str, queue.Queue] = {}
_ELEV_LOCK = threading.Lock()


def _elevate_launch(token: str, port: int) -> tuple[bool, str]:
    """Launch the fixed elevated probe through the platform's own escalator.

    Windows  -> PowerShell Start-Process -Verb RunAs (UAC prompt)
    macOS    -> osascript 'do shell script ... with administrator privileges'
    Linux    -> the PolicyKit helper, falling back to doas then sudo (BSDs)
    The command contains NO user input: token is hex, port an int, probe fixed
    in lethean.elevate. PYTHONPATH is passed so the elevated interpreter can
    import the package regardless of cwd. Blocks until the OS prompt resolves
    (the helper POSTs its result back before exiting)."""
    py = sys.executable or "python3"
    pkg_parent = str(Path(_devinfo.__file__).resolve().parent.parent)
    port = int(port)
    plat = sys.platform
    _pk = "pkexec"  # PolicyKit helper (shipped with every major Linux distro)
    try:
        if plat == "win32":
            ps = ("Start-Process -FilePath '{py}' -ArgumentList '-m','lethean.elevate','{tok}','{port}' "
                  "-Verb RunAs -WindowStyle Hidden").format(py=py.replace("'", "''"), tok=token, port=port)
            r = subprocess.run(["powershell", "-NoProfile", "-Command", ps],
                               capture_output=True, text=True, timeout=150)
            if r.returncode != 0:
                return False, "elevation was cancelled or denied at the Windows UAC prompt"
            return True, ""
        if plat == "darwin":
            inner = " ".join([f"PYTHONPATH={shlex.quote(pkg_parent)}", shlex.quote(py),
                              "-m", "lethean.elevate", shlex.quote(token), str(port)])
            r = subprocess.run(["osascript", "-e",
                                f"do shell script {shlex.quote(inner)} with administrator privileges"],
                               capture_output=True, text=True, timeout=150)
            if r.returncode != 0:
                return False, "elevation was cancelled or denied at the macOS password prompt"
            return True, ""
        for helper in (_pk, "doas", "sudo"):
            if shutil.which(helper):
                r = subprocess.run([helper, "env", f"PYTHONPATH={pkg_parent}", py,
                                    "-m", "lethean.elevate", token, str(port)],
                                   capture_output=True, text=True, timeout=150)
                if r.returncode != 0:
                    return False, (f"elevation failed ({helper} exited {r.returncode})"
                                   f"{' — ' + r.stderr.strip()[:160] if r.stderr.strip() else ''}")
                return True, ""
        return False, ("no escalation helper found — Linux: install policykit; "
                       "BSD: install doas or sudo")
    except subprocess.TimeoutExpired:
        return False, "the elevation prompt timed out"
    except FileNotFoundError as e:
        return False, f"escalation helper not available: {e}"
    except Exception as e:  # noqa: BLE001
        return False, f"elevation could not be launched: {e}"


@app.get("/api/network/this-device")
def network_this_device():
    """Local device network picture — computed live per request, never stored,
    no external calls. Gaps (missing tools, unprivileged process names) arrive
    as human-readable notes plus ports_limited=true; the UI offers elevation.
    Consent-gated (device_probe): this endpoint runs OS probes."""
    _require_consent("device_probe")
    return _devinfo.this_device()


@app.post("/api/network/ports-elevate")
def network_ports_elevate(request: Request):
    """One-shot elevation for the listening-ports probe only. Issues a token,
    launches the platform escalator, waits for the helper to POST the result
    back (max 90s after launch). Never required — unprivileged data stays
    available either way. Consent-gated (device_probe) like the probe itself."""
    _require_consent("device_probe")
    token = uuid.uuid4().hex
    q: queue.Queue = queue.Queue(maxsize=1)
    with _ELEV_LOCK:
        _ELEV_PENDING[token] = q
    port = request.url.port or int(os.environ.get("PORT", str(DEFAULT_PORT)))
    ok, why = _elevate_launch(token, port)
    if not ok:
        with _ELEV_LOCK:
            _ELEV_PENDING.pop(token, None)
        raise HTTPException(503, why)
    try:
        result = q.get(timeout=90)
    except queue.Empty:
        with _ELEV_LOCK:
            _ELEV_PENDING.pop(token, None)
        raise HTTPException(504, "the elevated probe never reported back — was it cancelled?")
    return result


@app.post("/api/network/elevated-result")
def network_elevated_result(request: Request, payload: dict):
    """Callback endpoint for the elevated helper. Only accepts the exact
    one-shot token this server issued, from localhost only."""
    # The single-use token is the real secret; the loopback check is
    # defense-in-depth against other LAN machines injecting results.
    # (LTHEAN_ALLOW_TESTSERVER whitelists starlette's "testclient" host for tests.)
    _local = ("127.0.0.1", "::1", "localhost")
    if os.environ.get("LTHEAN_ALLOW_TESTSERVER"):
        _local += ("testclient",)
    if request.client and request.client.host not in _local:
        raise HTTPException(403, "local callbacks only")
    token = str(payload.get("token") or "")
    with _ELEV_LOCK:
        q = _ELEV_PENDING.pop(token, None)
    if q is None:
        raise HTTPException(403, "unknown or already-used token")
    q.put(payload)
    return {"ok": True}


@app.post("/api/network/public-ip")
def network_public_ip(payload: dict | None = Body(default=None)):
    """E12: the ONLY feature in the app that talks to the internet — the
    owner-approved, clearly-labeled egress button. Requires confirm:true from
    the UI; the answer is shown once and never stored or logged."""
    if not (payload or {}).get("confirm"):
        raise HTTPException(400, "this makes an external request — the caller must confirm explicitly")
    try:
        r = httpx.get("https://api.ipify.org?format=json", timeout=8,
                      headers={"User-Agent": _browser.user_agent()})
        if r.status_code == 200:
            ip = (json.loads(r.text) or {}).get("ip")
            if ip:
                return {"ip": str(ip).strip(), "source": "ipify.org"}
    except Exception:  # noqa: BLE001 — fall through to the backup
        pass
    try:
        r = httpx.get("https://www.cloudflare.com/cdn-cgi/trace", timeout=8,
                      headers={"User-Agent": _browser.user_agent()})
        if r.status_code == 200:
            for line in r.text.splitlines():
                if line.startswith("ip="):
                    return {"ip": line.split("=", 1)[1].strip(), "source": "cloudflare.com"}
    except Exception:  # noqa: BLE001
        pass
    try:
        # round 32 (live-IP pass, 2026-12-25): third provider in the chain.
        # The owner's hardware firewall sinkholes api.ipify.org (DNS -> 0.0.0.0)
        # on the residential line; ifconfig.me answered fine from the same line.
        r = httpx.get("https://ifconfig.me/ip", timeout=8,
                      headers={"User-Agent": _browser.user_agent()})
        if r.status_code == 200:
            cand = r.text.strip()
            try:
                ipaddress.ip_address(cand)  # only return something that is actually an IP
            except ValueError:
                pass
            else:
                return {"ip": cand, "source": "ifconfig.me"}
    except Exception:  # noqa: BLE001
        pass
    raise HTTPException(502, "could not determine the public IP — all three lookup services unreachable")


# ------------------------------------------------- public-IP exposure (v0.4.27, roadmap #4)
@app.post("/api/network/public-exposure")
def network_public_exposure(payload: dict | None = Body(default=None)):
    """What do internet-scale scanners know about MY egress IP?

    Owner policy for external identity queries: never automatic, always an
    explicit confirm (same door as the egress-IP button above). The public IP
    is looked up ONCE (ipify/Cloudflare/ifconfig.me) and then sent to Shodan — the only
    engine verified to answer without an API key (live-probed 2026-12: their
    host API serves anonymous lookups for already-scanned IPs; 401 otherwise).
    Censys needs a paid plan, LeakIX has no public unauthenticated API — both
    are answered with honest 'no key/no API' rows instead of silent omissions.
    Results are shown once and never stored — same as the egress check."""
    if not (payload or {}).get("confirm"):
        raise HTTPException(400, "this sends your public IP to a third party — the caller must confirm explicitly")
    try:
        ip = network_public_ip({"confirm": True})["ip"]
    except HTTPException:
        raise HTTPException(502, "could not determine the public IP first — all lookup services unreachable")
    out = {"ip": ip, "engines": []}
    # --- Shodan: anonymous host lookup (only works for IPs they already track)
    try:
        r = httpx.get(f"https://api.shodan.io/shodan/host/{ip}",
                      headers={"User-Agent": _browser.user_agent()}, timeout=15)
        if r.status_code == 200:
            d = r.json() or {}
            ports = d.get("ports") or []
            hostnames = [h for h in (d.get("hostnames") or []) if h][:8]
            banners = d.get("data") or []
            svc = sorted({(b.get("product") or "").strip() for b in banners if (b.get("product") or "").strip()})[:6]
            snippet = []
            if ports: snippet.append("ports " + ", ".join(str(p) for p in ports[:12]))
            if hostnames: snippet.append("hostnames " + ", ".join(hostnames[:4]))
            if d.get("org"): snippet.append(str(d["org"])[:60])
            if svc: snippet.append("products " + ", ".join(svc)[:120])
            if d.get("last_update"): snippet.append("last seen " + str(d["last_update"])[:10])
            hit = bool(ports or hostnames or svc)
            out["engines"].append({
                "engine": "Shodan", "status": "hit" if hit else "clean",
                "title": "on file — here's what they see" if hit else "record exists, no detail shown",
                "url": f"https://www.shodan.io/host/{ip}",
                "snippet": " · ".join(snippet),
                "note": "full record (banners, vulns): shodan.io/host/" + ip})
        elif r.status_code == 401:
            out["engines"].append({"engine": "Shodan", "status": "not-tracked",
                                   "title": "no public record",
                                   "url": f"https://www.shodan.io/host/{ip}", "snippet": "",
                                   "note": "Shodan has no anonymous record for this IP (or it answers key-holders for this range)"})
        else:
            out["engines"].append({"engine": "Shodan", "status": "error",
                                   "title": f"HTTP {r.status_code}",
                                   "url": f"https://www.shodan.io/host/{ip}", "snippet": "", "note": ""})
    except Exception as e:  # noqa: BLE001 — one engine's failure never kills the rest
        out["engines"].append({"engine": "Shodan", "status": "error", "title": "request failed",
                               "url": "", "snippet": "", "note": type(e).__name__})
    # --- Censys / LeakIX: honest 'not available anonymously' rows (probed live)
    out["engines"].append({"engine": "Censys", "status": "no-key",
                           "title": "manual link", "url": f"https://search.censys.io/hosts/{ip}",
                           "snippet": "", "note": "API requires a (paid) account — open the link and search manually"})
    out["engines"].append({"engine": "LeakIX", "status": "no-api",
                           "title": "manual link", "url": f"https://leakix.net/host/{ip}",
                           "snippet": "", "note": "no public API — open the link to check manually"})
    return out


@app.get("/api/network/local-networks")
def network_local_networks():
    """Consent-gated (lan_scan): enumerating adapters is a system call.

    Subnet choices for the scanner's dropdown — OWNER-SCOPED (2026-12-19):
    only real local-network adapter networks, nothing else. The first version
    listed every resolved hostname IP + saved subnets, which surfaced VPN
    virtual NICs (Proton's 10.2.0.2/32, its CGNAT 100.85.0.1/24) and stale
    saved ranges the user didn't recognize and didn't want. Rules now:
      * skip loopback, link-local scopes, /32 point-to-point tunnel addresses
      * skip CGNAT 100.64.0.0/10 (tailscale/VPN-ish, not a local network)
      * the auto-detected network is always included (it IS the primary adapter)
    The list is computed live per request — no cache — so the UI's refresh
    button picks up network hops (home → café → phone hotspot) immediately.
    Custom ranges remain available via the Custom… escape hatch."""
    _require_consent("lan_scan")
    nets: list[str] = []

    def _add(s):
        s = (s or "").strip()
        if s and s not in nets and re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}/\d{1,2}", s):
            try:
                net = ipaddress.ip_network(s, strict=False)
            except ValueError:
                return
            if net.prefixlen >= 32 or net.overlaps(ipaddress.ip_network("100.64.0.0/10")):
                return
            nets.append(s)

    if sys.platform == "win32":
        # ipconfig: adapter blocks separated by blank lines; "IPv4 Address. . . : x"
        # followed by "Subnet Mask. . . : y" per adapter. Good enough for the
        # dropdown: pair each IPv4 with the next subnet mask seen.
        try:
            import subprocess
            raw = subprocess.run(["ipconfig"], capture_output=True, text=True,
                                 timeout=8).stdout
            ip = mask = None
            for line in raw.splitlines():
                if "IPv4 Address" in line or "IP Address" in line:
                    ip = line.split(":")[-1].strip()
                elif "Subnet Mask" in line:
                    mask = line.split(":")[-1].strip()
                if ip and mask:
                    try:
                        pl = ipaddress.IPv4Network(f"0.0.0.0/{mask}").prefixlen
                        _add(f"{ip}/{pl}")
                    except ValueError:
                        pass
                    ip = mask = None
        except Exception:  # noqa: BLE001 — best effort
            pass
    else:
        try:
            import json as _json
            import subprocess
            raw = subprocess.run(["ip", "-j", "addr"], capture_output=True,
                                 text=True, timeout=5).stdout
            for iface in _json.loads(raw or "[]"):
                flags = set(iface.get("flags", []))
                if "LOOPBACK" in flags or "DOWN" in flags:
                    continue
                for a in iface.get("addr_info", []):
                    if a.get("family") != "inet" or a.get("scope") == "link":
                        continue
                    _add(f"{a.get('local')}/{a.get('prefixlen', 24)}")
        except Exception:  # noqa: BLE001 — fall through to ifconfig
            try:
                import subprocess
                raw = subprocess.run(["ifconfig"], capture_output=True, text=True,
                                     timeout=5).stdout
                cur_net = None
                for line in raw.splitlines():
                    m = re.match(r"^(\S+).*flags|^(\w[\w-]*): flags", line)
                    if m and not line.startswith((" ", "\t")):
                        cur_net = (m.group(1) or m.group(2) or "")
                    m = re.search(r"inet (\d{1,3}(?:\.\d{1,3}){3})\s+netmask (0x[0-9a-fA-F]+|(?:\d{1,3}\.){3}\d{1,3})", line)
                    if m:
                        ip, nm = m.group(1), m.group(2)
                        if nm.startswith("0x"):
                            pl = bin(int(nm, 16).to_bytes(4, "little")).count("1")
                        else:
                            pl = ipaddress.IPv4Network(f"0.0.0.0/{nm}").prefixlen
                        if cur_net and cur_net.startswith("lo"):
                            continue
                        _add(f"{ip}/{pl}")
            except Exception:  # noqa: BLE001
                pass
    # The outbound-IP-based detection picks the DEFAULT route — which on a VPN
    # machine is the tunnel (e.g. Proton's 10.2.0.2 → a fabricated 10.2.0.0/24),
    # not the real LAN. The adapter list above is the truth when it's non-empty;
    # detection is only a fallback for when adapter parsing finds nothing.
    detected = ""
    try:
        detected = str(detect_network())
    except Exception:  # noqa: BLE001
        pass
    if not nets and detected:
        _add(detected)
    return {"networks": nets, "detected": detected}



@app.post("/api/{name}/login")
def login(name: str, payload: dict, profile: str = "default"):
    """Sync body → FastAPI runs it in the threadpool (network I/O)."""
    prof = _prof(profile, write=True)
    c = _connector(name, prof)
    if name == "reddit" and not payload.get("client_id"):
        raise HTTPException(400, "Missing client id / secret")
    try:
        st = c.login(payload)
    except Exception as e:  # noqa: BLE001
        raise HTTPException(400, str(e)[:300])
    _invalidate(name, prof)
    return st


@app.post("/api/{name}/logout")
def logout(name: str, profile: str = "default"):
    prof = _prof(profile, write=True)
    c = _connector(name, prof)
    c.logout()
    _invalidate(name, prof)
    return {"ok": True}


# ------------------------------------------------------------- oauth (generic)
@app.get("/auth/{name}", response_class=HTMLResponse)
def oauth_callback(name: str, request: Request):
    """Callback for any connector exposing handle_callback(params) — Reddit,
    Stack Exchange, and future OAuth platforms all land here. The callback
    doesn't carry the profile, so we match the OAuth `state` against each
    profile's stored oauth_state to find whose flow this is."""
    params = dict(request.query_params)
    state = params.get("state", "")
    c = None
    for p in store.list_profiles():
        inst = _connector(name, p["name"])
        if not hasattr(inst, "handle_callback"):
            break  # platform has no OAuth flow at all
        if inst.config().get("oauth_state") == state:
            c = inst
            break
    if c is None:
        # STRICT (owner decision 2027-01-02, F-009): a callback whose state
        # matches no profile is rejected outright — there must never be a
        # crossover of one profile's OAuth data onto another, so no fallback,
        # not even to "default". The user restarts the flow from the app.
        return ("<h2>Connection not matched</h2><p>This sign-in response did not match "
                "an open connection flow in Lethean. Start the connection again from "
                "the app.</p><p>You can close this window.</p>")
    try:
        c.handle_callback(params)
        _invalidate(name, c.account)
        return f"<h2>✓ {html.escape(c.display_name)} authorized</h2><p>You can close this window and go back to Lethean.</p>"
    except Exception as e:  # noqa: BLE001
        # S2 fix (2026-12-17): exception text can carry attacker-controlled OAuth
        # params reflected by connectors — escape before HTML interpolation.
        return f"<h2>{html.escape(c.display_name)} auth error</h2><p>{html.escape(str(e))}</p><p>You can close this window.</p>"


@app.post("/api/{name}/authorize")
def authorize(name: str, profile: str = "default"):
    prof = _prof(profile, write=True)
    c = _connector(name, prof)
    if not hasattr(c, "auth_url"):
        raise HTTPException(404, f"{name} has no OAuth flow")
    if not c.config().get("client_id"):
        raise HTTPException(400, "Save your client id first (Connect dialog)")
    state = uuid.uuid4().hex
    c.save_config({**c.config(), "oauth_state": state})
    return {"url": c.auth_url(state)}


# --------------------------------------------------------- device-code login (Teams-style)
@app.post("/api/{name}/device")
def device_start(name: str, profile: str = "default"):
    prof = _prof(profile, write=True)
    c = _connector(name, prof)
    if not hasattr(c, "start_device_flow"):
        raise HTTPException(404, f"{name} has no device-code flow")
    try:
        return c.start_device_flow()
    except Exception as e:  # noqa: BLE001
        raise HTTPException(400, str(e)[:300])


@app.get("/api/{name}/device")
def device_poll(name: str, profile: str = "default"):
    prof = _prof(profile)
    c = _connector(name, prof)
    if not hasattr(c, "poll_device_flow"):
        raise HTTPException(404, f"{name} has no device-code flow")
    return c.poll_device_flow()


# ------------------------------------------------------------- identity & footprint
# (defined BEFORE the /api/{name}/... routes so 'footprint' isn't captured as a platform)
IDENTITY_KEY = "__identity"
FOOTPRINT_PLATFORM = "__footprint"   # runs-table key for scheduled re-scans


def _identity(profile: str = "default") -> dict:
    return store.get_config(IDENTITY_KEY, profile) or {}


@app.get("/api/identity")
def identity_get(profile: str = "default"):
    prof = _prof(profile)
    d = _identity(prof)
    # v1.7.0 (multi-identity): the UI always reads the normalized entries list,
    # whatever shape is stored (legacy flat dicts normalize to one entry).
    d["entries"] = identity_entries(d)
    # B4: footprint rows, scan timestamp and summary are per-profile now.
    d["last_scan"] = (store.get_run(FOOTPRINT_PLATFORM, rule_key="scan", profile=prof) or {}).get("last_run_at")
    d["summary"] = store.footprint_summary(prof)
    return d


@app.put("/api/identity")
def identity_put(payload: dict, profile: str = "default"):
    prof = _prof(profile, write=True)
    # E11: region drives the broker-list filter — a bad value would silently
    # hide half the catalog, so reject it instead of storing it.
    region = (payload.get("region") or "").strip().lower()
    if region not in ("", "us", "eu", "global"):
        raise HTTPException(400, "region must be us, eu or global")
    # Crypto moved out of identity into its own feature (/api/wallets) — the keep-list
    # no longer carries it, so saving identity never touches (or wipes) a legacy crypto
    # value; the wallets getter migrates any leftover one into the wallet list.
    # v1.7.0 (multi-identity): identity is a LIST of entries; API keys, region and
    # toggles stay PROFILE-level (never per row — they are account credentials).
    # Entries carry no keys by construction; a legacy flat payload (no "entries"
    # key) is accepted and normalized to a single entry so old clients keep working.
    raw_entries = payload.get("entries")
    if isinstance(raw_entries, list):
        entries = []
        for e in raw_entries:
            if not isinstance(e, dict):
                continue
            ent = {k: str(e.get(k) or "").strip()[:2000] for k in IDENTITY_ENTRY_FIELDS}
            if any(ent.values()):  # a fully blank row is dropped, not stored
                entries.append(ent)
        if len(entries) > 25:
            raise HTTPException(400, "too many identity entries (max 25)")
    else:
        ent = {k: str(payload.get(k) or "").strip()[:2000]
               for k in ("name", "email", "phone", "address", "handles")}
        entries = [ent] if any(ent.values()) else []
    keep = {k: payload.get(k, "") for k in ("hibp_key", "emailrep_key")}
    keep["region"] = region
    keep["auto_rescan"] = bool(payload.get("auto_rescan", False))
    # Fix (owner report, pre-release): the opt-in reverse phone-lookup flag was
    # silently dropped here (the keep-list predates it), so it never survived a save.
    keep["check_phone_lookup"] = bool(payload.get("check_phone_lookup", False))
    keep["entries"] = entries
    # Dual-write discipline: mirror entry #1 into the legacy flat
    # fields so every existing consumer — broker-form autofill, exports, any old
    # reader — keeps working unchanged. `entries` is the source of truth from
    # v1.7.0 on; the mirror is rebuilt from it on every save, never the reverse.
    first = entries[0] if entries else {}
    for k in ("name", "email", "phone", "address", "handles"):
        keep[k] = first.get(k, "")
    store.set_config(IDENTITY_KEY, keep, prof)
    return {"ok": True}


# ------------------------------------------------------------- crypto wallets (own feature)
# Wallets live in their OWN per-profile config key, not inside identity: they are
# assets to monitor, not identity attributes. Detection-only (a blockchain can't be
# deleted from). Each wallet is checked on-chain via a free key-free public API
# (lethean/wallets.py). A legacy identity `crypto` value is migrated into the list
# on first read, so nothing is lost when the field moved out of the identity form.
WALLETS_KEY = "__wallets"


def _wallets_list(profile: str) -> list[dict]:
    return (store.get_config(WALLETS_KEY, profile) or {}).get("wallets") or []


def _migrate_legacy_crypto(prof: str, wallets: list[dict]) -> list[dict]:
    """Move a legacy identity `crypto` address into the wallet list, once.
    Idempotent: skipped when that address is already in the list."""
    legacy = (_identity(prof).get("crypto") or "").strip()
    if not legacy or any((w.get("address") or "").strip() == legacy for w in wallets):
        return wallets
    wallets = [{"id": uuid.uuid4().hex[:8], "label": "Migrated wallet",
                "address": legacy, "chain": _wallets.detect_chain(legacy) or "btc"}] + wallets
    store.set_config(WALLETS_KEY, {"wallets": wallets}, prof)
    return wallets


@app.get("/api/wallets")
def wallets_get(profile: str = "default"):
    prof = _prof(profile)
    wallets = _migrate_legacy_crypto(prof, _wallets_list(prof))
    return {"wallets": wallets, "chains": _wallets.CHAIN_ORDER,
            "chain_labels": {c: _wallets.chain_label(c) for c in _wallets.CHAIN_ORDER},
            "explorers": {c: _wallets.CHAINS[c]["explorer"] for c in _wallets.CHAIN_ORDER}}


@app.put("/api/wallets")
def wallets_put(payload: dict, profile: str = "default"):
    prof = _prof(profile, write=True)
    raw = (payload or {}).get("wallets")
    if not isinstance(raw, list):
        raise HTTPException(400, "wallets must be a list")
    clean: list[dict] = []
    seen: set[tuple] = set()
    for w in raw:
        w = w or {}
        addr = str(w.get("address") or "").strip()
        if not addr:
            continue
        chain = str(w.get("chain") or "").strip().lower() or _wallets.detect_chain(addr) or ""
        if chain and chain not in _wallets.CHAINS:
            raise HTTPException(400, f"unknown chain {chain!r}")
        key = (addr.lower(), chain)
        if key in seen:  # de-dupe the same address on the same chain
            continue
        seen.add(key)
        # ids are interpolated into the UI’s onclick handlers — keep them strictly
        # hex so a client-supplied id can never carry markup/quotes into the page.
        wid = str(w.get("id") or "")
        if not re.fullmatch(r"[0-9a-f]{1,32}", wid):
            wid = uuid.uuid4().hex[:8]
        clean.append({"id": wid,
                      "label": str(w.get("label") or "").strip(),
                      "address": addr, "chain": chain})
    store.set_config(WALLETS_KEY, {"wallets": clean}, prof)
    return {"ok": True, "wallets": clean}


@app.post("/api/wallets/check")
def wallets_check(payload: dict | None = Body(default=None), profile: str = "default"):
    """Check wallets on-chain — all by default, or one by {id}. Detection-only.
    Results are shown live and not persisted, so re-checking is on demand and the
    free public endpoints aren't hammered on every page load."""
    prof = _prof(profile, write=True)
    payload = payload if isinstance(payload, dict) else {}
    wallets = _wallets_list(prof)
    only = str(payload.get("id") or "")
    targets = [w for w in wallets if (not only or w.get("id") == only)]
    if not targets:
        raise HTTPException(400, "no wallets to check — add one first")
    results = []
    for w in targets:
        r = _wallets.wallet_check(w.get("address"), w.get("chain"))
        results.append({"id": w.get("id"), "label": w.get("label"),
                        "address": w.get("address"), **r})
    return {"results": results}


@app.post("/api/footprint/wayback")
def footprint_wayback(payload: dict = Body(default={}), profile: str = "default"):
    """P2 remainder (v0.4.31): is this known URL still retrievable from the Wayback
    Machine? URL-level companion to the domain-level Web Archives takedown kit.
    User-initiated only (button click), capped at 25 URLs per sweep, results cached
    server-side for an hour. Archive.md is a one-click door in the user's own browser,
    never a server-side probe (it CAPTCHAs datacenter IPs — a probe would lie)."""
    urls = [str(u).strip() for u in (payload.get("urls") or []) if str(u).strip()][:25]
    if not urls:
        raise HTTPException(400, "give me at least one URL to check")
    from .hygiene import wayback_sweep
    return {"results": wayback_sweep(urls)}


@app.post("/api/footprint/scan")
def footprint_scan(payload: dict | None = Body(default=None), profile: str = "default"):
    # Body is optional (identity comes from config) — a missing/empty JSON body
    # falls back to the default instead of 422ing. With `stream: true` the
    # response is an SSE stream of progress labels + a final `done` event.
    # (FastAPI parses the body itself; request.json() would need await, which a
    # sync handler can't do — that silently dropped {"stream": true}.)
    # `watch: true` (v0.4.25) ALSO opens a real headed browser for the web
    # searches so Mojeek's bot wall (and any captcha) gets a human window —
    # the same affordance the broker opt-outs' "watch" link uses. Headless
    # scans never open a window and never include Mojeek.
    prof = _prof(profile, write=True)
    if not isinstance(payload, dict):
        payload = {}
    d = _identity(prof)
    # v1.7.0 (multi-identity): every entry with a searchable value is scanned on
    # its own; profile-level settings (keys, region, toggles) apply to all.
    scans = _identity_scans(d)
    if not scans:
        raise HTTPException(400, "Set at least one identity value first (name, email or handles)")
    watch = bool(payload.get("watch"))

    def run(push=None):
        try:
            if not watch:
                rows, audit = _scan_identities(scans, push)
            else:
                rows, audit = _scan_with_watch_browser(scans, push, prof=prof)
        except HTTPException:
            raise  # M1: keep the 501 install-hint status — don't smear it into 502
        except Exception as e:  # noqa: BLE001
            raise HTTPException(502, f"scan failed: {str(e)[:300]}")
        n = store.upsert_footprint(rows, prof)
        # v0.6.16: a scan with failed legs proves NOTHING about removal — the
        # leg that failed simply didn't re-confirm its old rows, and marking
        # them removed on that silence was the false-"removed" bug. Only a
        # complete scan may mark removals; an incomplete one says so.
        incomplete = bool(audit.get("errors"))
        if not incomplete:
            seen = {(r["source"], r["url"]) for r in rows}
            store.mark_footprint_removed(seen, prof)
        store.set_run(FOOTPRINT_PLATFORM, _ts(), None,
                      rule_key="scan", profile=prof)
        return {"seen": n, "summary": store.footprint_summary(prof),
                "unverifiable": audit.get("unverifiable", 0),
                "not_matches": audit.get("nomatch", 0),
                "incomplete": incomplete,
                "legs_failed": audit.get("errors") or []}

    if not payload.get("stream"):
        return run()

    q: queue.Queue = queue.Queue()

    def worker():
        try:
            q.put({"type": "done", **run(lambda label: q.put({"type": "progress", "label": str(label)}))})
        except HTTPException as e:
            q.put({"type": "error", "detail": e.detail})
        except Exception as e:  # noqa: BLE001
            q.put({"type": "error", "detail": str(e)[:300]})

    threading.Thread(target=worker, daemon=True).start()

    return StreamingResponse(_sse_gen(q), media_type="text/event-stream", headers=_SSE_HEADERS)


# ------------------------------------------------------- multi-identity scan (v1.7.0)
FP_ENTRY_PAUSE_S = 2.0  # politeness pause between identity entries (the per-query
                        # pauses inside scan_identity still apply on top)


def _identity_scans(d: dict, fields: tuple = ("name", "email", "handles", "phone")) -> list[dict]:
    """The per-entry scan inputs: every identity entry with at least one
    searchable value in `fields`, merged with the profile-level settings
    (API keys, region, toggles) that apply to ALL entries. Entries without a
    searchable value are skipped — an address-only row doesn't justify a scan
    (same rule the flat shape had)."""
    profile_keys = {k: d[k] for k in ("hibp_key", "emailrep_key", "region",
                                      "auto_rescan", "check_phone_lookup") if d.get(k)}
    scans = []
    for e in identity_entries(d):
        if not any(str(e.get(k) or "").strip() for k in fields):
            continue
        m = dict(e)
        m.update(profile_keys)
        scans.append(m)
    return scans


def _scan_identities(identities: list[dict], push=None, browser_page=None):
    """Run scan_identity() once per identity entry (v1.7.0 multi-identity),
    accumulating stats/errors into ONE audit dict. With more than one identity
    queued and an entry carrying a label, progress labels get a “[Label] ”
    prefix so the owner can see whose scan is running. A short pause between
    entries keeps the search engines happy. Returns (rows, audit); one bad
    identity never sinks the others — it lands in audit["errors"] instead."""
    audit: dict = {"fetches": 0, "unverifiable": 0, "nomatch": 0, "errors": []}
    rows: list[dict] = []
    n = len(identities)
    for i, ident in enumerate(identities):
        lbl = str(ident.get("label") or "").strip()
        p2 = push
        if push and n > 1 and lbl:
            def p2(label, _l=lbl):
                push(f"[{_l}] {label}")
        if i:
            time.sleep(FP_ENTRY_PAUSE_S)
        sub: dict = {}
        try:
            rows.extend(scan_identity(ident, progress=p2, browser_page=browser_page, audit=sub))
        except Exception as e:  # noqa: BLE001 — legs catch internally; this is the last-resort net
            audit["errors"].append(f"identity {lbl or i + 1}: {type(e).__name__}")
            if push:
                push(f"identity {lbl or i + 1} failed: {type(e).__name__}")
            continue
        for k in ("fetches", "unverifiable", "nomatch"):
            audit[k] += int(sub.get(k) or 0)
        audit["errors"].extend(sub.get("errors") or [])
    return rows, audit


# ---------------------------------------------------------------- watch-mode scan browser (v0.4.25)
def _scan_with_watch_browser(identities: list[dict], push=None,
                             prof: str = "default"):
    """Multi-identity scan with ONE headed Chromium page shared by every entry
    (v1.7.0: the owner solves a Mojeek captcha once, not once per identity).
    The browser lifecycle is owned HERE (open -> scan all -> close), mirroring
    the broker 'watch' opt-outs. Playwright missing -> honest 501 (install
    hint); any other failure surfaces as 502 via the caller.
    Returns (rows, audit) like _scan_identities."""
    try:
        from playwright.sync_api import sync_playwright
        from .brokers_browser import _launch
    except ImportError:
        raise HTTPException(501, "Watch browser engine not ready — it installs automatically at startup; if this persists, reinstall requirements and restart")
    with sync_playwright() as pw:
        browser = _launch(pw, headless=False)
        audit_browser(prof, "footprint", "watch-scan")  # round 49: window audit trail
        try:
            ctx = browser.new_context(viewport={"width": 1280, "height": 860}, locale="en-US")
            page = ctx.new_page()
            if push:
                push("Browser window opened — solve any Mojeek captcha in it")
            return _scan_identities(identities, push, browser_page=page)
        finally:
            try:
                browser.close()
            except Exception:  # noqa: BLE001
                pass


@app.get("/api/footprint")
def footprint_list(profile: str = ""):
    """B4: ?profile= scopes rows/summary/last_scan to that profile (the UI's
    api() helper always sends it); without one the whole machine is returned.
    Rows keep their `profile` column either way, so consumers can group."""
    prof = _prof(profile) if profile else None
    lp = prof or "default"
    rows = store.footprint_rows(500, prof)
    # v0.6.13: tell the owner WHICH identity element each hit was found by.
    # Pure derivation from the stored query + the saved identity (footprint.
    # matched_kind), computed per row against that row's own profile so the
    # multi-profile view stays honest; old rows classify too, nothing migrated.
    idents = {}
    for r in rows:
        p = r.get("profile") or "default"
        if p not in idents:
            idents[p] = _identity(_prof(p))
        r["matched"] = _fp_matched_kind(r, idents[p])
        # v1.7.0: with multiple identities, WHICH row found it — “found by identity X”.
        r["matched_label"] = _fp_matched_label(r, idents[p])
    return {"rows": rows, "summary": store.footprint_summary(prof),
            "last_scan": (store.get_run(FOOTPRINT_PLATFORM, rule_key="scan", profile=lp) or {}).get("last_run_at")}


# ------------------------------------------------------- X cookie auto-capture
@app.post("/api/x/capture-cookies")
def capture_x_cookies(profile: str = "default"):
    """'Browser import': open a real Chromium window, let the user log in
    at x.com normally, and grab the session cookies straight from the browser."""
    prof = _prof(profile, write=True)
    import time as _t
    try:
        from playwright.sync_api import sync_playwright  # optional dependency
        from .brokers_browser import _launch  # chromium -> system chrome -> firefox
    except ImportError:
        raise HTTPException(501, "Watch browser engine not ready — it installs automatically at startup; if this persists, reinstall requirements and restart")
    audit_browser(prof, "x", "capture-cookies")  # round 49: window audit trail
    result: dict = {}
    with sync_playwright() as pw:
        try:
            browser = _launch(pw, headless=False)
        except RuntimeError as e:
            # Launch crash (binary present but dies at launch): honest 502
            # with the reason, not a raw traceback 500. _launch's message is
            # already user-facing ("no usable browser — …") — pass it through
            # verbatim instead of doubling the prefix (smoke pin).
            raise HTTPException(502, str(e)[:300])
        ctx = browser.new_context()
        page = ctx.new_page()
        page.goto("https://x.com/login", wait_until="domcontentloaded")
        deadline = _t.time() + 300
        while _t.time() < deadline:
            cookies = ctx.cookies("https://x.com")
            tok = next((c["value"] for c in cookies if c["name"] == "auth_token"), None)
            if tok:
                result = {
                    "auth_token": tok,
                    "ct0": next((c["value"] for c in cookies if c["name"] == "ct0"), ""),
                    "twid": next((c["value"] for c in cookies if c["name"] == "twid"), ""),
                }
                break
            _t.sleep(1)
        browser.close()
    if not result:
        raise HTTPException(408, "Timed out after 5 minutes waiting for the login")
    try:
        st = _connector("x", prof).login(result)
    except Exception as e:  # noqa: BLE001
        raise HTTPException(400, str(e)[:300])
    _invalidate("x", prof)
    return st


# ----------------------------------------------------------------- scan & items
@app.post("/api/{name}/scan")
def scan(name: str, payload: dict, profile: str = "default"):
    """Walk the platform (a SCAN job), store everything locally,
    and return the items matching the filter for the cleanup preview.

    With `stream: true` in the body the response is an SSE stream: progress
    events while the connector walks the platform, then a final `done` event
    carrying the same payload the sync path returns (or `error`)."""
    prof = _prof(profile, write=True)
    c = _connector(name, prof)
    f = Filter.from_dict(payload.get("filter", {}))
    cap = min(int(payload.get("cap", PREVIEW_CAP_DEFAULT)), PREVIEW_CAP_MAX)

    def run(push=None):
        scanned = 0
        matched: list[dict] = []
        found: list[dict] = []  # every walked item, uncapped — archive fodder
        pending: list[dict] = []
        # Round 59: connector progress lines (engine errors, per-engine hits)
        # stream as SSE log events — the SE page shows them live instead of a
        # silent zero (owner report 2027-01-02: google's block and ecosia's 403
        # were detected internally but never reached the UI). Throttled to one
        # event per second: some connectors call progress() per item, and the
        # stream must stay small. Consumers that don't know "log" ignore it.
        last_log = [0.0]

        def _conn_progress(msg):
            if not push:
                return
            now = time.time()
            if now - last_log[0] >= 1.0:
                last_log[0] = now
                push({"type": "log", "detail": str(msg)[:160]})

        def flush_pending():
            if pending:
                store.upsert_items(c.name, prof, pending)
                pending.clear()

        try:
            for it in c.list_items(f, progress=_conn_progress):
                scanned += 1
                found.append(it.to_dict())
                if len(matched) < cap:
                    matched.append(it.to_dict())
                # Batch the local upserts — one DB connection per item would add
                # a lock + connect round-trip to every row of a big scan.
                ex = {k: v for k, v in it.extra.items() if isinstance(v, (str, int, float, bool))}
                # media URLs are lists — keep them so stored items support reverse-image search
                mu = it.extra.get("media_urls")
                if isinstance(mu, list):
                    urls = [u for u in mu if isinstance(u, str)]
                    if urls:
                        ex["media_urls"] = urls
                pending.append({"kind": it.kind, "remote_id": it.id, "text": it.text,
                                "created_at": it.created_at.isoformat() if it.created_at else None,
                                "url": it.url, "extra": ex})
                if len(pending) >= 100:
                    flush_pending()
                if push and (scanned <= 3 or scanned % 25 == 0):
                    push({"type": "progress", "scanned": scanned, "matched": len(matched)})
                if scanned >= cap * 4 and not f.since:
                    break
            flush_pending()
        except Exception as e:  # noqa: BLE001
            raise HTTPException(502, f"{c.display_name} error: {str(e)[:300]}")
        archived = None
        archive_error = None
        if c.name == "searchengines" and found:
            # Owner directive (round 52): the Search Engines tool ALWAYS keeps a
            # local archive bundle of every scan's findings. The preview cap may
            # trim what cleanup shows, never what gets archived — deletion then
            # never loses the record of what the scan found. job_id 0 = "no job
            # row": the scan route walks inline and never creates one.
            try:
                res = write_archive(str(ARCHIVE_DIR), "searchengines", 0, found,
                                    account=prof)
                archived = res["json_path"].name
            except Exception as e:  # noqa: BLE001 — honest: report, never pretend
                archive_error = f"{type(e).__name__}: {str(e)[:120]}"
        return {"items": matched, "scanned": scanned,
                "truncated": len(matched) >= cap,
                "archived": archived, "archive_error": archive_error}

    if not payload.get("stream"):
        return run()

    q: queue.Queue = queue.Queue()

    def worker():
        try:
            q.put({"type": "done", **run(q.put)})
        except HTTPException as e:
            q.put({"type": "error", "detail": e.detail})
        except Exception as e:  # noqa: BLE001
            q.put({"type": "error", "detail": str(e)[:300]})

    threading.Thread(target=worker, daemon=True).start()

    return StreamingResponse(_sse_gen(q), media_type="text/event-stream", headers=_SSE_HEADERS)


@app.get("/api/{name}/items")
def items(name: str, status: str | None = None, kind: str | None = None, limit: int = 200,
          profile: str = "default"):
    prof = _prof(profile)
    _connector(name, prof)
    # B11: SQLite treats a NEGATIVE LIMIT as "no limit" — clamp to [0, 1000].
    return store.query_items(name, status=status, kind=kind,
                             limit=max(0, min(limit, 1000)), account=prof)


@app.get("/api/{name}/stats")
def stats(name: str, profile: str = "default"):
    prof = _prof(profile)
    c = _connector(name, prof)
    return {
        "counts": store.item_counts(c.name, prof),
        "deletions_by_day": store.deletions_by_day(30, account=prof),
        "recent_jobs": store.list_jobs(8, account=prof),
    }


# ----------------------------------------------------------------------- jobs
@app.post("/api/{name}/delete")
def start_delete(name: str, payload: dict, profile: str = "default"):
    prof = _prof(profile, write=True)
    c = _connector(name, prof)
    f = Filter.from_dict(payload.get("filter", {}))
    item_ids = payload.get("item_ids") or None
    archive = bool(payload.get("archive", False))
    passphrase = (payload.get("archive_passphrase") or "").strip() or None
    action = (payload.get("action") or "delete").strip().lower()
    replace_text = (payload.get("replace_text") or "").strip()
    if action not in ("delete", "edit", "dry_run"):  # E6: dry_run = walk + count + log, nothing touched
        raise HTTPException(400, f"unknown action {action!r}")
    if action == "edit":
        if not c.supports_edit:
            raise HTTPException(400, f"{c.display_name} has no in-place edit support yet")
        if not replace_text:
            raise HTTPException(400, "edit needs a replacement text")
    job_id = store.create_job(name, {"keywords": f.keywords, "since": f.since, "until": f.until,
                                     "types": sorted(f.types), "max_items": f.max_items,
                                     "action": action, "replace_text": replace_text or None},
                                     account=prof, state="queued")
    if item_ids:  # known up front → the UI can show a real progress bar
        store.update_job(job_id, total=len(item_ids))
    _CANCEL_EVENTS[job_id] = threading.Event()  # P4: pre-registered so cancel works while queued
    _submit_job((name, prof), (job_id, name, f, item_ids, archive, passphrase, prof, action, replace_text))
    return {"job_id": job_id}


def _batch_with_backoff(c, job_id: int, what: str, call):
    """E2: run one platform batch under adaptive rate-limit backoff.

    Before the FIRST attempt the per-platform cooldown is honoured (a platform
    throttled moments ago — possibly by a previous job on the same platform —
    cools down first; retries sleep their own computed wait, so no re-check).
    On a rate-limited batch: the throttle is recorded (per-platform streak →
    exponential cooldown, Retry-After honoured), we cool down and retry, up
    to two retries. If the batch is still refused we return (None, True) so
    the caller counts it as errors WITHOUT burning the per-item fallback
    into the same wall. Non-rate-limit exceptions propagate unchanged so the
    caller's existing per-item fallback still runs. A clean batch resets the
    platform's streak and clears its cooldown."""
    for attempt in range(3):
        if attempt == 0:
            cool = throttle_wait(c.name, c.account)
            if cool > 0:
                store.append_job_log(job_id, f"{what} batch: rate-limit cooldown "
                                             f"{cool:.0f}s before continuing")
                time.sleep(cool)
        try:
            res = call()
        except Exception as ex:  # noqa: BLE001 — classified below
            if not is_rate_limited(ex):
                raise
            ra = retry_after_of(ex)
            wait = note_rate_limited(c.name, c.account, ra)
            if attempt == 2:
                store.append_job_log(job_id, f"{what} batch: still rate-limited after "
                                             f"{wait:.0f}s cooldown — leaving this batch "
                                             f"for a later run")
                return None, True
            store.append_job_log(job_id, f"{what} batch: platform rate-limited — cooling "
                                         f"down {wait:.0f}s"
                                         + (f" (Retry-After {ra:.0f}s)" if ra else "")
                                         + f", retrying ({attempt + 1}/2)")
            time.sleep(wait)
            continue
        note_success(c.name, c.account)
        return res, False
    return None, True


def _norm_batch(res, n: int) -> list[bool]:
    """Batch results → per-item booleans. The contract is one bool per item;
    legacy (deleted, errors) tuples degrade to all-or-nothing attribution."""
    if isinstance(res, (list, tuple)) and len(res) == n and all(isinstance(x, bool) for x in res):
        return list(res)
    if isinstance(res, (tuple, list)) and len(res) == 2:
        d = max(0, min(n, int(res[0])))
        return [True] * d + [False] * (n - d)
    seq = [bool(x) for x in res]
    return (seq + [False] * n)[:n]


# E1: cooperative job cancellation — one Event per running job. The cancel
# endpoint sets it; _run_job checks it between items and stops after the
# current batch flushes (already-processed items stay processed).
_CANCEL_EVENTS: dict[int, threading.Event] = {}

def _ip_key(ip: str):
    """Q2: IP-aware sort key — valid IPs first (by version, then address bytes),
    unparseable values last (by raw string), so 10.0.0.9 sorts before 10.0.0.100."""
    try:
        a = ipaddress.ip_address(ip)
        return (0, a.version, a.packed)
    except (ValueError, TypeError, AttributeError):
        return (1, 0, str(ip).encode())


# P4: bounded job execution. One pool caps how many jobs run at once
# (max_workers=4); jobs for the SAME (platform, profile) serialize through a
# per-platform FIFO queue, so N clicks on one connector cannot N-way hammer
# its rate limits while different platforms still run in parallel. A queued
# job keeps state='queued' until a worker actually starts it (honest UI),
# cancel works while queued (the event is pre-registered at submit time),
# and the E3 startup sweep covers 'queued' orphans alongside 'running' ones.
_JOB_POOL = ThreadPoolExecutor(max_workers=4, thread_name_prefix="job")
_Q_LOCK = threading.Lock()
_PLATFORM_Q: dict[tuple[str, str], deque] = {}
_PLATFORM_ACTIVE: dict[tuple[str, str], int] = {}


def _submit_job(key: tuple[str, str], args: tuple):
    """Queue one job under its (platform, profile) key and dispatch it only
    when that platform has nothing in flight."""
    with _Q_LOCK:
        q = _PLATFORM_Q.setdefault(key, deque())
        q.append(args)
        if len(q) == 1 and not _PLATFORM_ACTIVE.get(key):
            _dispatch_job(key)


def _dispatch_job(key: tuple[str, str]):
    q = _PLATFORM_Q[key]
    args = q.popleft()
    _PLATFORM_ACTIVE[key] = _PLATFORM_ACTIVE.get(key, 0) + 1
    _JOB_POOL.submit(_run_job_tracked, key, args)


def _run_job_tracked(key: tuple[str, str], args: tuple):
    try:
        _run_job(*args)
    finally:
        _CANCEL_EVENTS.pop(args[0], None)  # P4: never leave a stale event, even if the job never started
        with _Q_LOCK:
            n = _PLATFORM_ACTIVE.get(key, 1) - 1
            if n > 0:
                _PLATFORM_ACTIVE[key] = n
            else:
                _PLATFORM_ACTIVE.pop(key, None)
            if _PLATFORM_Q.get(key):
                _dispatch_job(key)


def _run_job(job_id: int, name: str, f: Filter, item_ids: list[str] | None, archive: bool,
             archive_passphrase: str | None = None, account: str = "default",
             action: str = "delete", replace_text: str = ""):
    # P4: cancelled while queued — exit before touching the platform or the row;
    # the cancel endpoint already finalized the job when the user clicked.
    ev0 = _CANCEL_EVENTS.get(job_id)
    if (ev0 is not None and ev0.is_set()) or (store.get_job(job_id) or {}).get("state") == "cancelled":
        return
    c = _connector(name, account)
    selected = set(item_ids) if item_ids else None
    archived_items: list[dict] = []
    deleted = errors = matched = skipped = 0
    do_edit = action == "edit" and bool(replace_text)
    dry = action == "dry_run"  # E6: matching-only preview — no deletes, edits, bundle or item marks
    would = 0  # E6: dry-run counter (items that WOULD be deleted)
    cancelled = False
    ev = _CANCEL_EVENTS.setdefault(job_id, threading.Event())  # P4: reuse the event pre-registered at submit
    bundled = False  # E4: the bundle is written once — before deletions when possible

    def write_bundle() -> bool:
        """E4: write the archive bundle (JSON + optional enc copy + media).
        Returns True when written, or when there was nothing to write.

        Called BEFORE any deletion in the archive pass, so a crash mid-delete
        can't leave "deleted but not archived"; the finally-net call covers a
        collection-phase exception (the partial snapshot still gets archived,
        as before). E7/B3: account rides along so bundles are attributable to
        a profile (harvest + full-delete purge) without job-row lookups."""
        nonlocal bundled
        if bundled or not archived_items:
            return True
        bundled = True
        if dry:  # E6: never write the bundle in a dry run — report what it would contain
            store.append_job_log(job_id, f"dry run — archive NOT written "
                                         f"(would contain {len(archived_items)} item(s))")
            return True
        try:
            res = write_archive(str(ARCHIVE_DIR), name, job_id, archived_items,
                                passphrase=archive_passphrase, account=account)
            bits = [f"archive written: {res['json_path'].name}"]
            if res.get("enc_path"):
                bits.append(f"encrypted copy: {res['enc_path'].name}")
            if res.get("media_count"):
                bits.append(f"{res['media_count']} media files saved")
            store.append_job_log(job_id, " · ".join(bits))
            return True
        except Exception as e:  # noqa: BLE001
            store.append_job_log(job_id, f"archive failed: {e}")
            return False

    try:
        store.update_job(job_id, state="running")  # P4: honest flip queued -> running when a worker starts
        if dry:  # E6: say so up front — a dry-run log must never read like a real one
            store.append_job_log(job_id, "DRY RUN — matching only: nothing will be deleted, "
                                         "edited or archived")
        buf_edit: list = []
        buf_del: list = []

        def flush():
            # P1: buffer the bookkeeping for the whole platform batch and commit
            # it in a FEW store calls — one batched history INSERT
            # (add_history_batch) + one grouped status UPDATE per (kind, status)
            # + one job-progress UPDATE — instead of 3 connections/commits per
            # item. In sealed mode every write connection also ticks the
            # deferred-seal counter (_SEAL_EVERY), so this cuts full-file
            # re-seals ~10x for identical results. History rows keep their
            # order; a crash mid-flush loses at most this flush's bookkeeping
            # (the same window S8's deferred sealing already documents).
            nonlocal deleted, errors
            hist: list = []  # (item, status, error) — one add_history_batch per flush
            mark: dict = {}  # (kind, status) -> [remote ids] — grouped mark_items_deleted
            if buf_edit:
                batch, buf_edit[:] = buf_edit[: c.batch_size], []
                fell_back = False
                try:
                    res, exhausted = _batch_with_backoff(
                        c, job_id, "edit", lambda: c.edit_batch(batch, replace_text))
                except Exception as ex:  # noqa: BLE001 — not a rate limit: per-item fallback
                    fell_back = True
                    for it in batch:
                        try:
                            c.edit_item(it, replace_text)
                            deleted += 1
                            hist.append((it, "edited", ""))
                            mark.setdefault((it.kind, "EDITED"), []).append(it.id)
                        except Exception as e2:  # noqa: BLE001
                            errors += 1
                            hist.append((it, "error", str(e2)[:200]))
                    if c.batch_size > 1:
                        store.append_job_log(job_id, f"edit batch fallback: {ex}")
                if not fell_back and exhausted:
                    errors += len(batch)
                    for it in batch:
                        hist.append((it, "error",
                                     "platform rate-limited — batch left for a later run"))
                if not fell_back and not exhausted:
                    results = _norm_batch(res, len(batch))
                    for it, ok in zip(batch, results):
                        if ok:
                            deleted += 1
                            hist.append((it, "edited", ""))
                            mark.setdefault((it.kind, "EDITED"), []).append(it.id)
                        else:
                            errors += 1
                            hist.append((it, "error", ""))
            if buf_del:
                batch, buf_del[:] = buf_del[: c.batch_size], []
                fell_back = False
                try:
                    res, exhausted = _batch_with_backoff(
                        c, job_id, "delete", lambda: c.delete_batch(batch))
                except Exception as ex:  # noqa: BLE001 — not a rate limit: per-item fallback
                    fell_back = True
                    for it in batch:
                        try:
                            c.delete_item(it)
                            deleted += 1
                            hist.append((it, "deleted", ""))
                            mark.setdefault((it.kind, "DELETED"), []).append(it.id)
                        except Exception as e2:  # noqa: BLE001
                            errors += 1
                            hist.append((it, "error", str(e2)[:200]))
                    if c.batch_size > 1:
                        store.append_job_log(job_id, f"batch fallback: {ex}")
                if not fell_back and exhausted:
                    errors += len(batch)
                    for it in batch:
                        hist.append((it, "error",
                                     "platform rate-limited — batch left for a later run"))
                if not fell_back and not exhausted:
                    results = _norm_batch(res, len(batch))
                    for it, ok in zip(batch, results):
                        if ok:
                            deleted += 1
                            hist.append((it, "deleted", ""))
                            mark.setdefault((it.kind, "DELETED"), []).append(it.id)
                        else:
                            errors += 1
                            hist.append((it, "error", ""))
            if hist:
                store.add_history_batch(name, hist, account=account)
            for (kind, status), ids in mark.items():
                store.mark_items_deleted(name, ids, kind=kind, status=status, account=account)
            store.update_job(job_id, done=deleted, errors=errors)

        def route(it):
            """F-006 dedup: the edit/delete routing block the archive pass-2
            loop and the direct-scan loop previously carried as copy-paste twins."""
            if do_edit and c.can_edit(it):
                buf_edit.append(it)
                if len(buf_edit) >= c.batch_size:
                    flush()
            else:
                if do_edit:
                    store.append_job_log(job_id, f"{it.kind} {it.id}: no in-place edit — deleted instead")
                buf_del.append(it)
                if len(buf_del) >= c.batch_size:
                    flush()

        if archive:
            # E4: ARCHIVE FIRST. Pass 1 collects the matched snapshot (the same
            # item dicts the old code buffered for the finally-block archive),
            # the bundle goes to disk, and only then does pass 2 start
            # deletions — a crash mid-delete can no longer leave "deleted but
            # not archived". If the bundle fails, the job aborts BEFORE any
            # deletion: deleting without the requested copy would be exactly
            # the loss E4 exists to prevent.
            targets: list = []
            for it in c.list_items(f):
                if ev.is_set():  # E1: cooperative cancellation while matching
                    cancelled = True
                    store.append_job_log(job_id, "cancellation requested while matching — "
                                                 f"stopped after {matched} item(s), nothing deleted")
                    break
                matched += 1
                if selected and it.id not in selected:
                    continue
                if do_edit and c.can_edit(it) and (it.text or "").strip() == replace_text.strip():
                    skipped += 1  # already carries the replacement text — don't burn an API call
                    continue
                d = it.to_dict()
                # keep media URLs (lists) for the archiver — to_dict() flattens scalars only
                ex = it.extra or {}
                if isinstance(ex.get("media_urls"), list):
                    d["extra"]["media_urls"] = [u for u in ex["media_urls"] if isinstance(u, str)]
                archived_items.append(d)
                targets.append(it)
            if not write_bundle():
                raise RuntimeError("archive failed — aborting before any deletion")
            # Pass 2: deletions/edits over the already-archived snapshot.
            for it in targets:
                if ev.is_set():  # E1: cooperative cancellation between items
                    cancelled = True
                    store.append_job_log(job_id, f"cancellation requested — stopped after {deleted} item(s)")
                    break
                if dry:  # E6: count only — no buffering, no flush, no platform calls
                    would += 1
                    if would % 25 == 0:
                        store.update_job(job_id, done=would)
                    continue
                route(it)
            flush()
        else:
            for it in c.list_items(f):
                if ev.is_set():  # E1: cooperative cancellation between items
                    cancelled = True
                    store.append_job_log(job_id, f"cancellation requested — stopped after {deleted} item(s)")
                    break
                matched += 1
                if selected and it.id not in selected:
                    continue
                if do_edit and c.can_edit(it) and (it.text or "").strip() == replace_text.strip():
                    skipped += 1  # already carries the replacement text — don't burn an API call
                    continue
                if dry:  # E6: count only — no buffering, no flush, no platform calls
                    would += 1
                    if would % 25 == 0:
                        store.update_job(job_id, done=would)
                    continue
                route(it)
            flush()
        if cancelled:
            state = "cancelled"
        elif dry:  # E6: the summary IS the product of a dry run
            store.append_job_log(job_id, f"DRY RUN complete — {matched} matched, {would} would be deleted"
                                         + (f" and {would} would be archived" if archive else "")
                                         + " — nothing was touched")
            state = "done"
        else:
            if skipped:
                store.append_job_log(job_id, f"{skipped} item(s) already had the replacement text — skipped")
            state = "done" if errors == 0 else "done_with_errors"
    except Exception as e:  # noqa: BLE001
        state = "error"
        store.append_job_log(job_id, f"job failed: {e}")
    finally:
        _CANCEL_EVENTS.pop(job_id, None)  # E1: never leave a stale event behind
        # E4 net: a collection-phase failure still archives the partial snapshot
        # (the old finally-block behaviour); a no-op when the bundle was already
        # written before the deletions, or when there was nothing to archive.
        write_bundle()
        # E6: a dry run reports its WOULD-count as `done` (that is the progress the
        # user watched), while a real job keeps its deleted/error counters.
        store.update_job(job_id, state=state, done=(would if dry else deleted), errors=errors,
                        finished_at=_ts())


@app.get("/api/jobs")
def jobs(limit: int = 20, profile: str | None = None):
    prof = _prof(profile) if profile else None
    return store.list_jobs(min(limit, 100), account=prof)


@app.get("/api/jobs/{job_id}")
def job(job_id: int):
    j = store.get_job(job_id)
    if not j:
        raise HTTPException(404, "no such job")
    return j


@app.post("/api/jobs/{job_id}/cancel")
def cancel_job(job_id: int):
    """E1: cooperative cancellation. The job stops between items (after the
    current batch flushes); items already processed stay processed. 404 when
    no thread is running for that id (finished or unknown)."""
    row = store.get_job(job_id)
    if row is None:
        raise HTTPException(404, "no such job")
    if row.get("state") == "queued":  # P4: cancel before start — finalize here; the runner will skip it
        store.update_job(job_id, state="cancelled")
        store.append_job_log(job_id, "cancelled before start — nothing was processed")
        return {"cancelled": True, "job_id": job_id}
    ev = _CANCEL_EVENTS.get(job_id)
    if ev is None:
        raise HTTPException(404, "no such running job")
    ev.set()
    return {"cancelled": True, "job_id": job_id}


@app.get("/api/logs")
def get_logs(limit: int = 300, profile: str = "default", platform: str = ""):
    """E9: the whole Logs tab in one round trip — the captured console tail,
    probe warnings, recent jobs (deep-link to their logs), the activity audit
    trail (round 49) and the data dir. No user-controllable file paths are ever
    accepted or served. `platform` narrows the audit trail to one connector —
    the account page’s Logs tab uses it; Settings > Logs leaves it empty."""
    prof = _prof(profile)
    raw = None
    try:  # informational only: where this process's stdout points, if redirected
        tgt = os.readlink("/proc/self/fd/1")
        if tgt and not tgt.startswith(("/dev/", "pipe:", "socket:", "anon:")):
            raw = tgt
    except OSError:
        pass
    return {
        "console": list(LOG_BUFFER)[-max(1, min(limit, 2000)):],
        "console_total": len(LOG_BUFFER),
        "raw_path": raw,
        "probe_warnings": list(PROBE_WARNINGS)[-50:],
        "jobs": store.list_jobs(8, account=prof),
        "activity": store.list_activity(limit=200, account=prof, platform=platform or None),
        "data_dir": str(DATA_DIR),
    }


@app.get("/api/logs/download")
def download_logs():
    """E9: the full captured buffer as a downloadable plain-text file."""
    body = "\n".join(LOG_BUFFER)
    if body:
        body += "\n"
    return Response(content=body, media_type="text/plain",
                    headers={"Content-Disposition": 'attachment; filename="console.log"'})


@app.get("/api/history")
def history(limit: int = 50, profile: str | None = None):
    prof = _prof(profile) if profile else None
    return store.recent_history(min(limit, 200), account=prof)


@app.get("/api/dashboard")
def dashboard(profile: str = "default"):
    """Whole-app overview for the Home page in one round trip."""
    prof = _prof(profile)
    bundles = list_bundles(str(ARCHIVE_DIR))
    broker_counts = {"pending": 0, "submitted": 0, "confirmed": 0, "failed": 0}
    states = store.broker_states()
    for row in states.values():
        s = row.get("status", "pending")
        broker_counts[s] = broker_counts.get(s, 0) + 1
    # Roadmap #4 (2026-12-23): inputs for the Home status strip — recency and
    # progress for the feature areas the stat cards didn't cover yet.
    from . import updater
    net_files = sorted(NET_ARCHIVE_DIR.glob("scan-*.json")) if NET_ARCHIVE_DIR.is_dir() else []
    last_scan = net_files[-1].name[len("scan-"):-len(".json")] if net_files else None
    footprint_last = (store.get_run(FOOTPRINT_PLATFORM, rule_key="scan", profile=prof) or {}).get("last_run_at")
    ad_cases = [c for c in ((_adults_cfg(prof).get("cases")) or []) if isinstance(c, dict)]
    open_cases = sum(1 for c in ad_cases if (c.get("status") or "pending") != "removed")
    exp_keys = {s["key"] for s in EXPOSURE}
    hy_done = sum(1 for k, r in states.items() if k in exp_keys and r.get("status") in ("submitted", "confirmed"))
    upd_cached = updater._cache.get("data") or {}
    return {
        "items": store.overall_counts(),
        "recent_items": store.recent_items(12),
        "history": store.recent_history(10),
        "jobs": store.list_jobs(8),
        "deletions_by_day": store.deletions_by_day(30),
        "brokers": broker_counts,
        # machine-wide on purpose (B4: rows are per-profile; the dashboard totals all of them)
        "footprint": store.footprint_summary(),
        "archives": {"count": len(bundles), "recent": bundles[:5]},
        "runs": store.latest_run(prof),
        # Roadmap #4 status strip (2026-12-23)
        "net": {"scans": len(net_files), "last_scan": last_scan,
                "devices": len(store.net_devices())},
        "footprint_last": footprint_last,
        "adults_status": {"enabled": bool(_adults_cfg(prof).get("enabled")),
                          "cases": len(ad_cases), "open": open_cases},
        "consent": _privacy_state(),
        "autostart": _autostart_saved()["mode"],
        "backup_at": (store.get_config("__backup", "global") or {}).get("at"),
        "update": {"version": __version__, "last_check_at": updater._cache.get("at") or None,
                   "available": upd_cached.get("available")},
        "hygiene": {"done": hy_done, "total": len(EXPOSURE)},
    }


# ------------------------------------------------------------- disappearing mode
@app.get("/api/disappearing")
def disappearing_get(profile: str = "default"):
    prof = _prof(profile)
    cfg = store.get_config("__disappearing", prof) or {}
    out = {}
    for name in CONNECTORS:
        rule = cfg.get(name) if isinstance(cfg.get(name), dict) else {}
        run = store.get_run(name, profile=prof)
        last_result = None
        if (run or {}).get("last_job_id"):
            job = store.get_job(run["last_job_id"])
            if job:
                last_result = {"done": job["done"], "errors": job["errors"]}
        out[name] = {
            "enabled": bool(rule.get("enabled")),
            "days": int(rule.get("days", 30)),
            "archive": bool(rule.get("archive", False)),
            "last_run_at": (run or {}).get("last_run_at"),
            "last_job_id": (run or {}).get("last_job_id"),
            "last_result": last_result,
        }
    return out


@app.put("/api/disappearing")
def disappearing_put(payload: dict, profile: str = "default"):
    prof = _prof(profile, write=True)
    clean = {k: v for k, v in payload.items() if k in CONNECTORS and isinstance(v, dict)}
    # merge into the stored config so saving from a filtered UI view keeps hidden rules intact
    cur = store.get_config("__disappearing", prof) or {}
    merged = {**{k: v for k, v in cur.items() if k in CONNECTORS}, **clean}
    # B12: validate `days` on write so malformed rules never reach the runner
    for v in merged.values():
        if isinstance(v, dict) and "days" in v:
            try:
                v["days"] = max(1, int(v["days"]))
            except (TypeError, ValueError):
                v["days"] = 30
    store.set_config("__disappearing", merged, prof)
    return {"ok": True}


def _run_disappearing_for(name: str, rule: dict, profile: str = "default") -> int | None:
    if name not in CONNECTORS:
        return None
    try:
        days = max(1, int(rule.get("days", 30)))
    except (TypeError, ValueError):
        days = 30  # B12: a malformed stored rule must not 500 or abort the run-all loop
    f = Filter(since=str(date.today() - timedelta(days=days)))
    job_id = store.create_job(name, {"since": f.since, "disappearing": True}, account=profile, state="queued")
    _CANCEL_EVENTS[job_id] = threading.Event()  # P4: pre-registered so cancel works while queued
    _submit_job((name, profile), (job_id, name, f, None, bool(rule.get("archive", False)), None, profile))
    return job_id


@app.post("/api/disappearing/run")
def disappearing_run(profile: str = "default"):
    prof = _prof(profile, write=True)
    cfg = store.get_config("__disappearing", prof) or {}
    started = []
    for name, rule in cfg.items():
        if not isinstance(rule, dict) or not rule.get("enabled"):
            continue
        job_id = _run_disappearing_for(name, rule, prof)
        if job_id:
            store.set_run(name, _ts(), job_id, profile=prof)
            started.append({"platform": name, "job_id": job_id})
    return {"started": started}


# ------------------------------------------------------------- scheduler thread
def _utc_epoch(ts: str) -> float:
    """B5+Q1-rem: parse a stored timestamp → true UTC epoch seconds, DST-proof.

    Accepts every form our own writers/migrations produce or leave behind:
    the canonical ISO-UTC form storage._now() writes ('…+00:00'), the legacy
    Z-suffixed form pre-Q1 rows carry ('…Z'), and — defensively — naive
    stamps, which we read as UTC (that's what the historical gmtime writers
    meant). N2 fix: the Z-only strptime survived Q1 untested against the new
    writers, so every post-Q1 last_run_at raised ValueError and all three
    cadence gates (footprint/automation/network sweeps) failed OPEN — every
    profile re-scanned every cycle instead of honoring its cadence.
    Raises ValueError on genuinely malformed input (callers guard)."""
    s = ts.strip()
    if s.endswith(("Z", "z")):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        dt = datetime.strptime(s, "%Y-%m-%dT%H:%M:%S")  # naive canonical — fall through as UTC
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


FP_SCANS_PER_CYCLE = 2  # B4: stagger — a huge profile roster can't block the loop for minutes


def _footprint_sweep(now: float, cadence_h: int = 24) -> int:
    """B4: per-profile footprint re-scan. Each profile with auto_rescan on is
    gated by its OWN run timestamp — the old code shared one 'default' row and
    broke after the first profile, so later profiles were never considered and
    one profile's recency held everyone else back. At most FP_SCANS_PER_CYCLE
    profiles scan per cycle (the rest roll over to the next), and one profile's
    failure (network, HIBP key, …) never stops the others or later sections.
    Returns how many profiles were scanned."""
    scanned = 0
    for prof in [p["name"] for p in store.list_profiles()]:
        if store.crypto_enabled() and not store.is_unlocked():
            break  # B6: locked mid-cycle — stop this section quietly
        if scanned >= FP_SCANS_PER_CYCLE:
            break  # B4: stagger — the rest wait for the next cycle
        ident = _identity(prof)
        # v1.7.0: auto-rescan considers every identity entry, not just the flat one.
        scans = _identity_scans(ident, fields=("name", "email", "handles"))
        if not (ident.get("auto_rescan") and scans):
            continue
        run = store.get_run(FOOTPRINT_PLATFORM, rule_key="scan", profile=prof)
        last = (run or {}).get("last_run_at")
        due = True
        if last:
            try:
                last_t = _utc_epoch(last)  # B5: DST-proof UTC parse
                due = now - last_t >= cadence_h * 3600
            except ValueError:
                pass
        if not due:
            continue
        try:
            rows, _audit = _scan_identities(scans)
            store.upsert_footprint(rows, prof)
            store.mark_footprint_removed({(r["source"], r["url"]) for r in rows}, prof)
            store.set_run(FOOTPRINT_PLATFORM, _ts(),
                          None, rule_key="scan", profile=prof)
            scanned += 1
        except Exception as e:  # noqa: BLE001 — one bad profile can't stop the sweep
            print(f"[scheduler] footprint scan ({prof}): {e}")
    return scanned


def _scheduler_loop(interval_s: int = 300, cadence_h: int = 24):
    """Scheduled deletions run 'while the app is open' — enabled rules re-run at most
    every `interval_s`, any enabled rule whose last run is older than
    `cadence_h` hours fires a cleanup job."""
    while True:
        time.sleep(interval_s)
        # encrypted-but-locked: nothing can run — skip quietly (no log noise)
        if store.crypto_enabled() and not store.is_unlocked():
            continue
        try:
            now = time.time()
            for prof in [p["name"] for p in store.list_profiles()]:
                if store.crypto_enabled() and not store.is_unlocked():
                    break  # B6: locked mid-cycle — stop this section quietly
                cfg = store.get_config("__disappearing", prof) or {}
                for name, rule in cfg.items():
                    if not isinstance(rule, dict) or not rule.get("enabled"):
                        continue
                    run = store.get_run(name, profile=prof)
                    last = (run or {}).get("last_run_at")
                    if last:
                        try:
                            last_t = _utc_epoch(last)  # B5: DST-proof UTC parse
                            if now - last_t < cadence_h * 3600:
                                continue
                        except ValueError:
                            pass
                    job_id = _run_disappearing_for(name, rule, prof)
                    if job_id:
                        store.set_run(name, _ts(), job_id, profile=prof)
            # Footprint re-scan: daily PER PROFILE while the app is open, when
            # that profile has auto_rescan on (B4 — see _footprint_sweep).
            _footprint_sweep(now, cadence_h)
            # Network scan: machine-wide, but scheduled per profile config.
            # Consent-first: with lan_scan off the whole section is skipped —
            # a stale "run automatically" config must never fire a sweep.
            if not _privacy_state()["lan_scan"]:
                continue
            for prof in [p["name"] for p in store.list_profiles()]:
                if store.crypto_enabled() and not store.is_unlocked():
                    break  # B6: locked mid-cycle — stop this section quietly
                ncfg = store.get_config(NET_KEY, prof) or {}
                if not ncfg.get("enabled") or ncfg.get("stealth"):
                    continue  # Round 55: stealth pauses scheduled sweeps
                run = store.get_run(NET_KEY, rule_key="scan", profile=prof)
                last = (run or {}).get("last_run_at")
                due = True
                if last:
                    try:
                        last_t = _utc_epoch(last)  # B5: DST-proof UTC parse
                        due = now - last_t >= float(ncfg.get("cadence_h", 24)) * 3600
                    except ValueError:
                        pass
                if not due:
                    continue
                try:
                    res = net_scan(want_mdns=True)
                    store.upsert_net_devices(res["devices"])
                    ts = _ts()
                    ncfg["last_macs"] = [d["mac"] for d in res["devices"]]
                    ncfg["last_network"] = res["network"]
                    store.set_config(NET_KEY, ncfg, prof)
                    if ncfg.get("archive"):
                        _save_net_archive(res, ts)
                    store.set_run(NET_KEY, ts, None, rule_key="scan", profile=prof)
                except Exception as e:  # noqa: BLE001
                    print(f"[scheduler] network scan: {e}")
                break  # one LAN per machine — first due profile wins the cycle
        except RuntimeError as e:
            # B6: the encrypted DB was locked mid-cycle (store._conn guard) —
            # expected when the user locks while a scan is running. Stay quiet
            # and retry next cycle instead of spamming the log (lethean-live.log
            # once collected 14 of these lines from one locked session).
            if "database is locked" in str(e):
                continue
            print(f"[scheduler] {e}")
        except Exception as e:  # noqa: BLE001
            print(f"[scheduler] {e}")


_scheduler_started = False
_sched_lock_fd = None  # kept alive for the process lifetime — closing it releases the lock


def _start_scheduler():
    """Run the scheduler in exactly ONE process. With multiple uvicorn workers each
    imports this module, so a non-blocking file lock decides which worker owns it;
    the others skip (idempotent within a process too)."""
    global _scheduler_started, _sched_lock_fd
    if _scheduler_started:
        return
    try:
        fd = open(DATA_DIR / ".scheduler.lock", "a+")
        try:
            import fcntl  # POSIX
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except ImportError:  # Windows
            import msvcrt
            fd.seek(0)
            msvcrt.locking(fd.fileno(), msvcrt.LK_NBLCK, 1)
    except OSError:
        return  # another process holds the lock — it runs the scheduler
    _sched_lock_fd = fd
    _scheduler_started = True
    threading.Thread(target=_scheduler_loop, daemon=True).start()


_start_scheduler()


# ------------------------------------------------------------------- data brokers
def _why_manual(b) -> str:
    """Roadmap #5: the honest per-broker reason a row is not browser-automatable.
    Derived from catalog facts (method, URL, hint) — never invented. Categories:
    email (GDPR mailto route) · phone (phone/postal) · portal (government site)
    · waf (form behind a captcha wall — reserved, hints don't carry it today;
    runtime WAF blocks surface in the submit note) · nourl (no public page)
    · form (manual web form)."""
    if b.method == "email":
        return "email"
    hint = (b.hint or "").lower()
    if not b.url:
        return "nourl"
    dom = (b.domain or "").lower()
    if dom.endswith(".gov") or ".gov/" in (b.url or "").lower():
        return "portal"
    if any(k in hint for k in ("captcha", "cloudflare", "turnstile")):
        return "waf"
    if "phone" in hint or "mail:" in hint:
        return "phone"
    return "form"


@app.get("/api/brokers")
def brokers_list(profile: str = "default"):
    """E11: region-aware broker list. Each profile carries a region on its
    identity ('us' default | 'eu' | 'global'); a 'eu' profile hides the
    US-centric catalog (region='us' entries) and surfaces the EU/GDPR set
    (region='eu'/'global'), whose opt-out route is a pre-filled GDPR erasure
    mailto rather than a form. 'global' shows everything."""
    prof = _prof(profile)
    states = store.broker_states()
    ident = _identity(prof)
    region = (ident.get("region") or "us").strip().lower()
    if region not in ("us", "eu", "global"):
        region = "us"
    out = []
    for b in broker_catalog:
        bregion = getattr(b, "region", "") or "us"
        if region == "eu" and bregion == "us":
            continue  # US-centric broker, EU profile — hidden
        if region == "us" and bregion == "eu":
            continue  # EU broker, US profile — hidden (still reachable via global)
        row = states.get(b.key, {})
        mailto = ""
        if b.method == "email":
            mailto = build_gdpr_mailto(b, ident)
        out.append({"key": b.key, "name": b.name, "domain": b.domain, "method": b.method,
                    "category": b.category, "priority": b.priority,
                    "url": b.url, "hint": b.hint, "region": bregion,
                    "email": b.email, "ccpa_registry": b.ccpa_registry, "ca": b.ca,
                    "mailto": mailto,
                    "why_manual": _why_manual(b) if b.method in ("email", "manual") else "",
                    "watching": _watches.is_open(f"broker:{b.key}"),
                    "status": row.get("status", "pending"),
                    "last_attempt": row.get("last_attempt"), "note": row.get("note", "")})
    # Catalog totals for the header breakdown (owner, 2026-12-23): the UI shows
    # where the rest of the catalog lives next to the visible count, so "Brokers
    # (626)" never reads like hundreds went missing. The hidden-region slice is
    # NOT in `out` (that's the point of the region filter), so only the server
    # can report it.
    hidden_region = {}
    if region == "us":
        hidden_region = {"eu": sum(1 for b in broker_catalog
                                   if (getattr(b, "region", "") or "us") == "eu")}
    elif region == "eu":
        hidden_region = {"us": sum(1 for b in broker_catalog
                                   if (getattr(b, "region", "") or "us") == "us")}
    return {"brokers": out, "identity": _identity(prof), "region": region,
            "catalog": {"total": len(broker_catalog), "hidden_region": hidden_region}}


@app.post("/api/brokers/{key}/submit")
def brokers_submit(key: str, payload: dict | None = None, profile: str = "default"):
    prof = _prof(profile, write=True)
    b = BY_KEY.get(key)
    if not b:
        raise HTTPException(404, f"Unknown broker {key!r}")
    headless = (payload or {}).get("headless", True) is not False
    # browser-method submits can take ~2 min (captcha waits) — threadpool handles it
    status, note = submit_broker(store, b, _identity(prof), headless=headless)
    return {"status": status, "note": note}


@app.post("/api/brokers/{key}/mark")
def brokers_mark(key: str, payload: dict):
    b = BY_KEY.get(key)
    if not b:
        raise HTTPException(404, f"Unknown broker {key!r}")
    status = payload.get("status")
    if status not in ("pending", "submitted", "confirmed", "failed"):
        raise HTTPException(400, "status must be pending|submitted|confirmed|failed")
    store.set_broker(key, status=status,
                     last_attempt=_ts(),
                     note=payload.get("note") or None)
    return {"ok": True}


# ── Roadmap #5: live watch windows (shared lifecycle in lethean/watches.py) ──
# "Watch" on a browser-method row stays the visible auto-submit (see submit).
# Every OTHER row with a URL gets a persistent VISIBLE in-app browser window on
# the opt-out page, so manual flows (forms behind captcha walls, state portals,
# phone/mail routes with a reference page) can be finished by hand inside the
# app's own browser instead of bouncing to an external tab.


@app.post("/api/brokers/{key}/watch")
def brokers_watch_open(key: str, profile: str = "default"):
    b = BY_KEY.get(key)
    if not b:
        raise HTTPException(404, f"Unknown broker {key!r}")
    if not b.url:
        raise HTTPException(400, "No opt-out page to watch — follow the broker's hint")
    from .brokers_browser import browser_available, autofill_visible
    ok, why = browser_available()
    if not ok:
        raise HTTPException(503, why)
    ident = _identity(_prof(profile, write=True))

    def _prepare(page, sess):
        # Live automation preview (roadmap card): the fill report lands on the
        # session timeline via watches.py; a captcha, if the page raises one,
        # is recorded here so the UI can explain why that step is manual.
        sess["autofill"] = autofill_visible(page, ident)
        from .brokers_browser import _detect_captcha
        cap = _detect_captcha(page)
        if cap:
            sess["captcha"] = cap
            _watches.step(sess, "captcha", kind=cap)

    _sess, already = _watches.ensure_open(f"broker:{key}", b.url, _prepare)
    if not already:
        audit_browser(_prof(profile, write=True), "brokers", key)  # round 49: window audit trail
    resp = {"ok": True}
    if already:
        resp["already_open"] = True
    return resp


@app.post("/api/brokers/{key}/watch/close")
def brokers_watch_close(key: str):
    if key not in BY_KEY:
        raise HTTPException(404, f"Unknown broker {key!r}")
    _watches.close(f"broker:{key}")
    return {"ok": True}


@app.get("/api/brokers/{key}/watch")
def brokers_watch_status(key: str):
    return _watches.status(f"broker:{key}")


@app.post("/api/brokers/check-confirmations")
def brokers_check_confirmations(profile: str = "default"):
    prof = _prof(profile, write=True)
    mail = {name: CONNECTORS[name](store, prof) for name in ("gmail", "outlook", "proton")}
    confirmed = check_confirmations(store, mail)
    return {"confirmed": confirmed}


# ------------------------------------------------------------------- data hygiene
HYGIENE_KEY = "__hygiene__"


@app.get("/api/hygiene/exposure")
def hygiene_exposure(profile: str = "default"):
    prof = _prof(profile)
    ident = _identity(prof)
    email = (ident.get("email") or "").strip()
    states = store.broker_states()
    out = []
    for s in EXPOSURE:
        row = states.get(s["key"], {})
        entry = {
            "key": s["key"], "name": s["name"], "method": s["method"],
            "search_url": s.get("search", "").format(email=email) if email else "",
            "note": s.get("note", ""),
            "optout_url": s.get("optout_url") or s.get("fallback_url") or "",
            "mailto": build_mailto(s, email),
            "status": row.get("status", "pending"),
            "last_attempt": row.get("last_attempt"), "note_state": row.get("note", ""),
        }
        out.append(entry)
    return {"services": out, "email": email,
            "hibp_key_set": bool((ident.get("hibp_key") or "").strip())}


@app.post("/api/hygiene/exposure/{key}/mark")
def hygiene_exposure_mark(key: str, payload: dict):
    if not any(s["key"] == key for s in EXPOSURE):
        raise HTTPException(404, f"Unknown exposure service {key!r}")
    status = payload.get("status")
    if status not in ("pending", "submitted", "confirmed", "failed"):
        raise HTTPException(400, "status must be pending|submitted|confirmed|failed")
    store.set_broker(key, status=status,
                     last_attempt=_ts(),
                     note=payload.get("note") or None)
    return {"ok": True}


@app.post("/api/hygiene/exposure/hibp-check")
def hygiene_hibp_check(payload: dict | None = None, profile: str = "default"):
    prof = _prof(profile, write=True)
    ident = _identity(prof)
    email = ((payload or {}).get("email") or ident.get("email") or "").strip()
    key = (ident.get("hibp_key") or "").strip()
    if not email:
        raise HTTPException(400, "No email set — add one on the Footprint page")
    if not key:
        raise HTTPException(400, "No HIBP API key set — add one on the Footprint page (free)")
    try:
        breaches = hibp_breaches(email, key)
    except Exception as e:  # noqa: BLE001
        raise HTTPException(502, f"HIBP check failed: {str(e)[:200]}")
    return {"email": email, "count": len(breaches),
            "breaches": [b.get("name", "") for b in breaches[:25]]}


# Audit F-027 (round A, 2027-01): /api/hygiene/exposure/hibp-optout REMOVED.
# It called footprint.hibp_optout(), which POSTed to /api/v3/optout/{email} —
# an endpoint that does not exist in HIBP's API (every call 404'd). HIBP's real
# opt-out is a Cloudflare-Turnstile-gated website flow that also requires the
# user to click an emailed verification link, so it cannot be automated from
# here (probed live 2027-01-02). The UI links to https://haveibeenpwned.com/OptOut
# via the EXPOSURE catalog's optout_url instead.


@app.get("/api/hygiene/archives")
def hygiene_archives(domain: str = "", profile: str = "default"):
    prof = _prof(profile)
    cfg = store.get_config(HYGIENE_KEY, prof) or {}
    d = (domain or cfg.get("domain") or "").strip()
    if not d:
        return {"plan": None, "domain": ""}
    ident = _identity(prof)
    plan = archive_plan(d, name=(ident.get("name") or "").strip())
    return {"plan": plan, "domain": d}


@app.post("/api/hygiene/archives")
def hygiene_archives_save(payload: dict, profile: str = "default"):
    prof = _prof(profile, write=True)
    cfg = store.get_config(HYGIENE_KEY, prof) or {}
    cfg["domain"] = (payload.get("domain") or "").strip()
    store.set_config(HYGIENE_KEY, cfg, prof)
    return {"ok": True}


# v0.6.28: phone-lookup hygiene — confirmed reverse-lookup listings (the Footprint
# opt-in check) cross-referenced with the broker catalog so each hit carries the
# site's opt-out URL and its existing opt-out status (marking happens on the
# Data Brokers page via the same broker key, so there is exactly one tracker).
@app.get("/api/hygiene/phone-lookup")
def hygiene_phone_lookup(profile: str = "default"):
    prof = _prof(profile)
    rows = [r for r in store.footprint_rows(500, prof)
            if (r.get("source") or "").startswith("phone-lookup:")]
    states = store.broker_states()
    by_domain = {b.domain: b for b in broker_catalog}
    hits = []
    for r in rows:
        if r.get("status") == "removed":
            continue  # the user already confirmed removal — drop it from the list
        dom = r.get("domain") or (r.get("source") or "").split(":", 1)[-1]
        b = by_domain.get(dom)
        hits.append({
            "site": (r.get("title") or dom).split(" lists")[0],
            "domain": dom,
            "listing_url": r.get("url", ""),
            "last_seen": r.get("last_seen"),
            "broker_key": b.key if b else "",
            "optout_url": b.url if b else "",
            "optout_status": states.get(b.key, {}).get("status", "") if b else "",
        })
    hits.sort(key=lambda h: h["domain"])
    return {"hits": hits, "checked": bool(( _identity(prof).get("phone") or "").strip())}


# ----------------------------------------------------------------------- archives
@app.get("/api/archives")
def archives_list():
    return list_bundles(str(ARCHIVE_DIR))


@app.get("/api/archives/file")
def archives_file(platform: str, name: str):
    try:
        p = bundle_path(str(ARCHIVE_DIR), platform, name)
    except ValueError as e:
        raise HTTPException(404, str(e))
    return FileResponse(p, filename=p.name)


# ----------------------------------------------------------------- backup & restore
@app.get("/api/searchengines/config")
def searchengines_config(profile: str = "default"):
    """Pre-fill for the dedicated Search Engines page (v0.4.32 — moved out of
    Accounts: this connector is a tool, not an account). The cse_key is never
    echoed — only whether one is saved — so the page can offer "leave blank to
    keep it" without exposing the secret."""
    from .platforms.searchengines import DEFAULT_ENGINES
    c = _connector("searchengines", _prof(profile))
    cfg = c.config() or {}
    return {"queries": cfg.get("queries", ""), "engines": cfg.get("engines", ""),
            "cse_id": cfg.get("cse_id", ""), "has_cse_key": bool(cfg.get("cse_key")),
            "indexnow_key": cfg.get("indexnow_key", ""),
            "default_engines": list(DEFAULT_ENGINES)}


@app.get("/api/update/check")
def update_check(force: int = 0):
    """Auto-update check against GitHub Releases (v0.4.30) — the ONE optional
    outbound request the app can make, behind the Settings → About toggles
    (default: on app start only). Never fatal: a missing repo, no releases or
    a network failure answer {ok: false, error: ...} with a 200, so the UI can
    show an honest "couldn't check" instead of a crash. force=1 bypasses the
    30-minute server-side cache (the manual button)."""
    from . import updater
    from . import __version__ as _ver
    return updater.check(_ver, force=bool(force))


@app.get("/api/version")
def version():
    return {"version": __version__}


def _backup_counts() -> dict:
    # P2: no lock acquisition here ON PURPOSE — the only caller (/api/nuke)
    # holds store._lock around the whole wipe. Since P2 the store shares ONE
    # sqlite connection, so every _conn() user outside storage.py must hold
    # store._lock or race with lock()/swap_in_new_db()/nuke closing it.
    with store._conn() as c:
        out = {}
        for t in ("profiles", "config", "items", "history", "jobs",
                  "brokers", "footprint", "net_devices"):
            out[t] = c.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
    return out


@app.get("/api/dbcrypto/status")
def dbcrypto_status():
    # B18: `tier` tells the UI WHICH seal is active — 'machine' (Tier 1,
    # always-on), 'passphrase' (Tier 2) or null (plain, or sealed-and-locked
    # with no transition seen yet). Tracked in memory; no trial-unsealing.
    return {"enabled": store.crypto_enabled(), "unlocked": store.is_unlocked(),
            "tier": store.crypto_tier()}


@app.post("/api/dbcrypto/enable")
def dbcrypto_enable(payload: dict = Body(default={})):
    pp = (payload.get("passphrase") or "").strip()
    if len(pp) < 8:  # S7-min fix (2026-12-17): was 4 — trivially brute-forceable
        raise HTTPException(400, "choose a passphrase of at least 8 characters")
    try:
        store.enable_or_upgrade(pp)  # S8: plain-enable OR Tier1→Tier2 upgrade
    except ValueError as e:
        raise HTTPException(400, str(e))
    # E8: explicitly enabling a passphrase in Settings answers the first-run
    # question in spirit — never nag with the prompt afterwards.
    store.mark_setup_complete("enabled")
    return {"enabled": True, "unlocked": True}


@app.post("/api/dbcrypto/unlock")
def dbcrypto_unlock(payload: dict = Body(default={})):
    try:
        info = store.unlock((payload.get("passphrase") or ""))
    except ValueError as e:
        raise HTTPException(400, str(e))
    # E3: a Tier-2 DB boots locked, so the startup reconciliation was skipped —
    # now that the rows are readable, orphaned 'running' jobs get their honest
    # 'interrupted' state (also covers a runtime lock/unlock cycle).
    try:
        n = store.reconcile_orphan_jobs()
        if n:
            print(f"[unlock] {n} orphaned job(s) marked 'interrupted'")
        tz = store.normalize_legacy_ts()  # Q1: legacy Z timestamps -> canonical +00:00
        if tz:
            print(f"[unlock] {tz} legacy timestamp(s) normalized to ISO-UTC")
        _apply_netid()  # v0.4.34: the saved Web identity was unreadable while locked
    except Exception as e:  # noqa: BLE001 — never fail an unlock over bookkeeping
        print(f"[unlock] orphan-job reconciliation failed: {e}")
    return {"enabled": True, "unlocked": True,
            "stale_live": bool(info and info.get("stale_live"))}


def _public_ip_or_400(host: str) -> None:
    """S4 fix: resolve `host` and refuse any non-public address (SSRF guard:
    blocks 127.0.0.1, 10/8, 172.16/12, 192.168/16, 169.254.169.254 metadata,
    IPv6 equivalents). Raises HTTPException(400) on a private/unresolvable host."""
    import ipaddress
    import socket
    try:
        infos = socket.getaddrinfo(host, None)
    except (socket.gaierror, OSError):
        raise HTTPException(400, "image host did not resolve")
    if not infos:
        raise HTTPException(400, "image host did not resolve")
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if (ip.is_private or ip.is_loopback or ip.is_link_local
                or ip.is_reserved or ip.is_multicast or ip.is_unspecified):
            raise HTTPException(400, "image url resolves to a non-public address")


class _PinnedIPTransport(httpx.HTTPTransport):
    """Audit F-008 (round A): DNS-rebinding TOCTOU fix.
    
    Resolves the hostname once, validates all IPs are public, then pins the
    first public IP for the actual connection. This closes the window where
    malicious DNS returns a public IP for the check but a private IP for connect.
    """
    
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._pinned_host = None
    
    def handle_request(self, request):
        """Resolve + validate, then pin the IP for this request."""
        import socket
        import ipaddress
        
        url = request.url
        if url.host and not self._pinned_host:
            # Resolve once
            try:
                infos = socket.getaddrinfo(url.host, url.port)
            except (socket.gaierror, OSError):
                raise HTTPException(400, "image host did not resolve")
            
            # Validate all IPs are public
            for info in infos:
                ip = ipaddress.ip_address(info[4][0])
                if (ip.is_private or ip.is_loopback or ip.is_link_local
                        or ip.is_reserved or ip.is_multicast or ip.is_unspecified):
                    raise HTTPException(400, "image url resolves to a non-public address")
            
            # Pin the first public IP
            self._pinned_host = infos[0][4][0]
        
        # Rewrite URL to use the pinned IP
        if self._pinned_host:
            request.url = request.url.copy_with(host=self._pinned_host)
        
        return super().handle_request(request)


@app.get("/api/image/proxy")
def image_proxy(url: str):
    """Fetch an image server-side (no CORS) so the UI can copy it to the
    clipboard for reverse-image engines. Capped at 15 MB, no-store."""
    if not url.startswith(("http://", "https://")) or len(url) > 2048:
        raise HTTPException(400, "bad image url")
    from urllib.parse import urljoin
    from .browser import page_headers
    cap = 15 * 1024 * 1024
    seen = set()
    try:
        # Audit F-008 (round A): use pinned-IP transport to close DNS-rebinding TOCTOU
        with httpx.Client(headers=page_headers(), follow_redirects=False, timeout=15,
                         transport=_PinnedIPTransport()) as c:
            cur = url
            for _hop in range(6):
                if cur in seen:
                    raise HTTPException(400, "redirect loop")
                seen.add(cur)
                # S4 fix (2026-12-17): validate EVERY hop's resolved IPs —
                # loopback/private/link-local/reserved targets are refused (SSRF).
                # F-008: transport now pins the resolved IP for the actual connect.
                _public_ip_or_400(httpx.URL(cur).host)
                with c.stream("GET", cur) as r:
                    if r.status_code in (301, 302, 303, 307, 308):
                        loc = r.headers.get("location")
                        if not loc:
                            raise HTTPException(502, "redirect without location")
                        cur = urljoin(cur, loc)
                        continue
                    if r.status_code != 200:
                        raise HTTPException(502, f"image host returned HTTP {r.status_code}")
                    ct = (r.headers.get("content-type") or "").split(";")[0].strip()
                    if not ct.startswith("image/"):
                        ct = "application/octet-stream"
                    buf = bytearray()
                    for chunk in r.iter_bytes(65536):  # S4: cap WHILE streaming
                        buf.extend(chunk)
                        if len(buf) > cap:
                            raise HTTPException(413, "image too large (15 MB cap)")
                    return Response(content=bytes(buf), media_type=ct,
                                    headers={"Cache-Control": "no-store"})
            raise HTTPException(502, "too many redirects")
    except HTTPException:
        raise
    except httpx.HTTPError as e:
        raise HTTPException(502, f"could not fetch image: {str(e)[:120]}")
    except (OSError, ValueError) as e:
        raise HTTPException(400, f"bad image url: {str(e)[:120]}")


def _revimg_fetch_temp(url: str) -> str:
    """Download an image to a temp file for engine upload (stage 2, v0.4.28).
    Same discipline as /api/image/proxy: every hop's resolved IPs must be
    public (SSRF guard), 6-hop redirect budget, 15 MB streaming cap, and the
    content-type must be an image. The caller deletes the file."""
    import mimetypes
    import tempfile
    from urllib.parse import urljoin
    from .browser import page_headers
    cap = 15 * 1024 * 1024
    seen: set = set()
    cur = url
    try:
        # Audit F-008 (round A): use pinned-IP transport to close DNS-rebinding TOCTOU
        with httpx.Client(headers=page_headers(), follow_redirects=False, timeout=20,
                         transport=_PinnedIPTransport()) as c:
            for _hop in range(6):
                if cur in seen:
                    raise HTTPException(400, "redirect loop")
                seen.add(cur)
                # F-008: transport now pins the resolved IP for the actual connect.
                _public_ip_or_400(httpx.URL(cur).host)
                with c.stream("GET", cur) as r:
                    if r.status_code in (301, 302, 303, 307, 308):
                        loc = r.headers.get("location")
                        if not loc:
                            raise HTTPException(502, "redirect without location")
                        cur = urljoin(cur, loc)
                        continue
                    if r.status_code != 200:
                        raise HTTPException(502, f"image host returned HTTP {r.status_code}")
                    ct = (r.headers.get("content-type") or "").split(";")[0].strip()
                    if not ct.startswith("image/"):
                        raise HTTPException(400, "that url is not an image")
                    buf = bytearray()
                    for chunk in r.iter_bytes(65536):
                        buf.extend(chunk)
                        if len(buf) > cap:
                            raise HTTPException(413, "image too large (15 MB cap)")
                    ext = mimetypes.guess_extension(ct) or ".jpg"
                    fd, path = tempfile.mkstemp(prefix="lethean-revimg-", suffix=ext)
                    with os.fdopen(fd, "wb") as f:
                        f.write(buf)
                    return path
            raise HTTPException(502, "too many redirects")
    except httpx.HTTPError as e:
        raise HTTPException(502, f"could not fetch image: {str(e)[:120]}")
    except (OSError, ValueError) as e:
        raise HTTPException(400, f"bad image url: {str(e)[:120]}")


def _revimg_run_browser(engine_key: str, image_url: str, tmp_path: str | None) -> dict:
    """Open the headed window, run one engine search, answer with the rows.
    Shared by /api/revimg/search (image by URL) and /api/revimg/upload (image
    the user picked on this machine, v0.4.29). Playwright missing -> honest
    501 with the install hint (M1 lesson: HTTPException must survive the
    blanket except below)."""
    audit_browser("default", engine_key, "revimg")  # round 49: window audit trail
    from . import revimg
    try:
        from playwright.sync_api import sync_playwright  # optional dependency
        from .brokers_browser import _launch
    except ImportError:
        raise HTTPException(501, "Install it first: pip install playwright && "
                                 "playwright install chromium")
    try:
        with sync_playwright() as pw:
            browser = _launch(pw, headless=False)
            try:
                ctx = browser.new_context(viewport={"width": 1280, "height": 860},
                                          locale="en-US")
                page = ctx.new_page()
                rows = revimg.run(engine_key, image_url, tmp_path, page)
                try:
                    final_url = page.url
                except Exception:  # noqa: BLE001 — page closed mid-read
                    final_url = ""
                return {"engine": engine_key, "rows": rows, "final_url": final_url}
            finally:
                try:
                    browser.close()
                except Exception:  # noqa: BLE001
                    pass
    except HTTPException:
        raise  # keep 400/413/501 statuses — never smear them into 502
    except Exception as e:  # noqa: BLE001
        raise HTTPException(502, f"in-app search failed: {str(e)[:300]}")


@app.post("/api/revimg/search")
def revimg_search(payload: dict | None = Body(default=None)):
    """In-app reverse image search (stage 2, v0.4.28) — same headed-browser
    door as the footprint watch scan (M1) and the broker opt-outs: open a real
    Chromium window, let the user click any captcha in it, poll for parseable
    results and answer with the rows. Nothing is stored — rows are shown once."""
    from . import revimg
    if not isinstance(payload, dict):
        payload = {}
    engine_key = str(payload.get("engine") or "")
    image_url = str(payload.get("url") or "")
    if engine_key not in revimg.ENGINES:
        raise HTTPException(400, "unknown engine")
    if not image_url.startswith(("http://", "https://")) or len(image_url) > 2048:
        raise HTTPException(400, "bad image url")
    tmp_path: str | None = None
    try:
        if revimg.ENGINES[engine_key].needs_file:
            tmp_path = _revimg_fetch_temp(image_url)
        return _revimg_run_browser(engine_key, image_url, tmp_path)
    finally:
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


@app.get("/api/revimg/images")
def revimg_images(profile: str = "default"):
    """Every image this profile has stored — one row per image URL, across all
    platforms and ANY status (present, removed or archived). Powers the
    Reverse Image Search page (v0.4.29); the UI only ever searches on an
    explicit click — nothing here triggers a request to any engine."""
    prof = _prof(profile)
    out: list[dict] = []
    for it in store.query_image_items(account=prof):
        for u in (it.get("media_urls") or []):
            out.append({"platform": it.get("platform") or "",
                        "kind": it.get("kind") or "",
                        "status": it.get("status") or "",
                        "when": it.get("created_at") or it.get("first_seen") or "",
                        "url": u})
    return {"images": out, "total": len(out)}


@app.post("/api/revimg/upload")
async def revimg_upload(engine: str = Form(...), file: UploadFile = File(...)):
    """In-app search for an image the USER picked on this machine (v0.4.29).
    The bytes travel exactly as far as the search needs: this server's temp
    file, then into the headed browser window that runs the engine. Nothing is
    stored afterwards. TinEye is refused honestly — it indexes by public URL
    and has no upload path."""
    from . import revimg
    if engine not in revimg.ENGINES:
        raise HTTPException(400, "unknown engine")
    eng = revimg.ENGINES[engine]
    if not eng.needs_file:
        raise HTTPException(400, f"{eng.name} searches by public URL — it cannot take "
                                 "a local file; pick a stored image instead")
    ct = (file.content_type or "").split(";")[0].strip().lower()
    if not ct.startswith("image/") or ct == "image/svg+xml":
        raise HTTPException(400, "that file is not a raster image (png / jpeg / webp / gif)")
    cap = 15 * 1024 * 1024
    data = await file.read(cap + 1)
    if len(data) > cap:
        raise HTTPException(413, "image too large (15 MB cap)")
    if not data:
        raise HTTPException(400, "empty file")
    import mimetypes
    import tempfile
    ext = mimetypes.guess_extension(ct) or ".jpg"
    fd, tmp_path = tempfile.mkstemp(prefix="lethean-revimg-up-", suffix=ext)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        return _revimg_run_browser(engine, "", tmp_path)
    finally:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass


# ------------------------------------------------- adults-only connectors (v0.4.38)
# Per-profile gating (owner decision 2026-12-22): each profile carries its own
# “adult content” toggle and EVERY endpoint below (except /status, which the UI
# needs to decide whether to render the nav entry) 403s unless that profile
# enabled it — “why expose what you aren't using”. Storage is the config table
# (platform '__adults', keyed by profile), so it is per-profile by construction
# and delete_profile() purges it with everything else. The engine — site catalog,
# templates, the honest probe classifier, the NCII suite — lives in
# lethean/adults.py; this block is routing + storage only.
# SAFETY: nothing here is scheduled, nothing auto-probes, nothing auto-submits,
# no media is ever stored — probes read status + snippets, classify, discard.
ADULTS_KEY = "__adults"


def _adults_cfg(prof: str) -> dict:
    return store.get_config(ADULTS_KEY, prof) or {}


def _adults_save(prof: str, cfg: dict) -> None:
    store.set_config(ADULTS_KEY, cfg, prof)


def _require_adults(prof: str) -> None:
    if not (store.get_config(ADULTS_KEY, prof) or {}).get("enabled"):
        raise HTTPException(403, "adult-content tools are off for this profile — enable them with the toggle in the profile manager (\u2699)")


def _adults_site_dict(s) -> dict:
    return {"key": s.key, "name": s.name, "kind": s.kind, "blurb": s.blurb,
            "probe_url": s.probe_url, "deep_links": dict(s.deep_links),
            "steps": list(s.steps), "templates": list(s.templates),
            "connector": s.connector, "family_note": s.family_note}


@app.get("/api/adults/status")
def adults_status(profile: str = "default"):
    """Never gated — the UI needs this to decide whether to render the Adults nav entry."""
    prof = _prof(profile)
    return {"enabled": bool(_adults_cfg(prof).get("enabled")), "site_count": len(_adults.SITES)}


@app.post("/api/adults/enable")
def adults_enable(payload: dict | None = Body(default=None), profile: str = "default"):
    prof = _prof(profile, write=True)
    cfg = _adults_cfg(prof)
    cfg["enabled"] = bool((payload or {}).get("enabled"))
    _adults_save(prof, cfg)
    return {"enabled": cfg["enabled"]}


@app.get("/api/adults/sites")
def adults_sites(profile: str = "default"):
    """The whole gated payload in one call: catalog + template kinds + NCII suite
    + this profile's cases. One round trip so the page renders in one paint."""
    prof = _prof(profile)
    _require_adults(prof)
    from . import adults as _adults
    cfg = _adults_cfg(prof)
    return {"sites": [_adults_site_dict(s) | {"watching": _watches.is_open(f"adults:{s.key}"),
                                              "watch_url": _adults.watch_url_for(s)}
                      for s in _adults.SITES],
            "templates": [{"key": k.key, "title": k.title, "when": k.when,
                           "fields": [{"key": f[0], "label": f[1], "placeholder": f[2], "multiline": f[3]}
                                      for f in k.fields], "footer": k.footer}
                          for k in _adults.TEMPLATE_KINDS.values()],
            "ncii": _adults.NCII,
            "cases": cfg.get("cases") or []}


@app.post("/api/adults/{key}/watch")
def adults_watch_open(key: str, profile: str = "default"):
    """Roadmap #1 tier-3: persistent visible window on the site's removal/
    settings page, pre-filled with the footprint identity (+ the first
    supported letter when the page offers a free-text box). Never submits —
    the irreversible final click always stays a human."""
    _require_adults(_prof(profile, write=True))
    from . import adults as _adults
    from .brokers_browser import browser_available
    site = _adults.site_by_key(key)
    if not site:
        raise HTTPException(404, f"Unknown site {key!r}")
    url = _adults.watch_url_for(site)
    if not url:
        raise HTTPException(400, f"{site.name}: no removal/settings page to watch — use the playbook")
    ok, why = browser_available()
    if not ok:
        raise HTTPException(503, why)
    ident = _identity(profile)
    letter = ""
    if site.templates:
        try:
            rep = _adults.render_template(site.templates[0],
                                          {"name": ident.get("name", ""), "email": ident.get("email", "")},
                                          site.name)
            letter = rep.get("text") or ""
        except Exception:  # noqa: BLE001 — a missing letter must not block the window
            letter = ""
    _sess, already = _watches.ensure_open(
        f"adults:{key}", url,
        lambda page, sess: sess.__setitem__(
            "autofill", _adults.autofill_adults_page(page, ident, letter)))
    if not already:
        audit_browser(_prof(profile, write=True), key, "watch")  # round 49: window audit trail
    resp = {"ok": True}
    if already:
        resp["already_open"] = True
    return resp


@app.post("/api/adults/{key}/watch/close")
def adults_watch_close(key: str, profile: str = "default"):
    _require_adults(_prof(profile, write=True))
    from . import adults as _adults
    if not _adults.site_by_key(key):
        raise HTTPException(404, f"Unknown site {key!r}")
    _watches.close(f"adults:{key}")
    return {"ok": True}


@app.get("/api/adults/{key}/watch")
def adults_watch_status(key: str, profile: str = "default"):
    _require_adults(_prof(profile))
    return _watches.status(f"adults:{key}")


def _adults_browser_probe(site, handle: str) -> dict:
    """Tier-1b: the authoritative confirmation through a HEADED Chromium window
    (the user's real connection, real Chrome — same affordance as the Mojeek
    watch scan). Classifies with the same honest rules; the body is never
    stored, only the verdict comes back."""
    try:
        from playwright.sync_api import sync_playwright
        from .brokers_browser import _launch
    except ImportError:
        raise HTTPException(501, "Watch browser engine not ready — it installs automatically at startup; if this persists, reinstall requirements and restart")
    handle = handle.lstrip("@").strip("/")
    if not handle:
        raise HTTPException(400, "handle is required")
    url = site.probe_url.format(handle=handle)
    try:
        with sync_playwright() as pw:
            browser = _launch(pw, headless=False)  # audited by the route (has the profile)
            try:
                ctx = browser.new_context(viewport={"width": 1280, "height": 860},
                                          user_agent=_browser.page_headers().get("User-Agent"))
                page = ctx.new_page()
                resp = page.goto(url, wait_until="domcontentloaded", timeout=30000)
                status = resp.status if resp else None
                body = page.content()[:200_000]
            finally:
                try:
                    browser.close()
                except Exception:  # noqa: BLE001
                    pass
        out = _adults.classify_probe(status, body)
    except HTTPException:
        raise
    except Exception as e:  # noqa: BLE001
        out = _adults.classify_probe(None, err=str(e)[:160])
    out["url"] = url
    out["via"] = "browser"
    return out


@app.post("/api/adults/probe")
def adults_probe(payload: dict | None = Body(default=None), profile: str = "default"):
    """User-initiated ONLY — no scheduler hook touches this endpoint, ever.
    via='server' (default) is the fast pass with honest classification; a block
    or a wall is 'unknown', never 'absent'. via='browser' is the authoritative
    confirmation through the watch browser."""
    prof = _prof(profile, write=True)
    _require_adults(prof)
    from . import adults as _adults
    payload = payload or {}
    site = _adults.site_by_key(str(payload.get("site") or ""))
    if not site:
        raise HTTPException(400, "unknown site")
    handle = str(payload.get("handle") or "").strip()
    via = str(payload.get("via") or "server")
    if via not in ("server", "browser"):
        raise HTTPException(400, "via must be server|browser")
    if via == "browser":
        if not site.probe_url:
            raise HTTPException(400, f"{site.name}: no auto-probe URL pattern — use the playbook")
        audit_browser(prof, site.key, "exposure-probe")  # round 49: window audit trail
        return _adults_browser_probe(site, handle)
    return _adults.probe_server(site, handle, user_agent=_browser.page_headers().get("User-Agent", ""))


@app.post("/api/adults/template")
def adults_template(payload: dict | None = Body(default=None), profile: str = "default"):
    """Render a starting-point letter. PURE text generation — the app never
    sends anything; the user copies/downloads and sends it themselves."""
    prof = _prof(profile, write=True)
    _require_adults(prof)
    from . import adults as _adults
    payload = payload or {}
    site = _adults.site_by_key(str(payload.get("site") or ""))
    try:
        return _adults.render_template(str(payload.get("kind") or ""),
                                       payload.get("fields") or {},
                                       site.name if site else str(payload.get("site_name") or ""))
    except ValueError as e:
        raise HTTPException(400, str(e))


_ADULTS_CASE_STATUSES = ("pending", "requested", "removed")


@app.post("/api/adults/cases")
def adults_cases(payload: dict | None = Body(default=None), profile: str = "default"):
    """Per-profile cleanup tracking (same spirit as broker opt-out state): one
    row per (site, target) with status pending → requested → removed. Stored in
    the same '__adults' config blob, capped at 200 rows, purged with the profile."""
    prof = _prof(profile, write=True)
    _require_adults(prof)
    from . import adults as _adults
    payload = payload or {}
    cfg = _adults_cfg(prof)
    cases = [c for c in (cfg.get("cases") or []) if isinstance(c, dict)]
    action = str(payload.get("action") or "add")
    site = str(payload.get("site") or "")
    if not _adults.site_by_key(site):
        raise HTTPException(400, "unknown site")
    target = str(payload.get("target") or "").strip()[:300]
    if action == "add":
        if not target:
            raise HTTPException(400, "target is required")
        if any(c.get("site") == site and c.get("target") == target for c in cases):
            raise HTTPException(409, "case already exists")
        status = str(payload.get("status") or "pending")
        if status not in _ADULTS_CASE_STATUSES:
            raise HTTPException(400, "status must be pending|requested|removed")
        cases.append({"site": site, "target": target, "status": status,
                      "note": str(payload.get("note") or "")[:300], "ts": _ts()})
    elif action == "update":
        hit = False
        for c in cases:
            if c.get("site") == site and c.get("target") == target:
                if payload.get("status") is not None:
                    if payload["status"] not in _ADULTS_CASE_STATUSES:
                        raise HTTPException(400, "status must be pending|requested|removed")
                    c["status"] = payload["status"]
                if payload.get("note") is not None:
                    c["note"] = str(payload["note"])[:300]
                c["ts"] = _ts()
                hit = True
        if not hit:
            raise HTTPException(404, "no such case")
    elif action == "remove":
        before = len(cases)
        cases = [c for c in cases if not (c.get("site") == site and c.get("target") == target)]
        if len(cases) == before:
            raise HTTPException(404, "no such case")
    else:
        raise HTTPException(400, "action must be add|update|remove")
    cfg["cases"] = cases[-200:]
    _adults_save(prof, cfg)
    return {"cases": cfg["cases"]}


@app.get("/api/adults/ncii")
def adults_ncii(profile: str = "default"):
    prof = _prof(profile)
    _require_adults(prof)
    from . import adults as _adults
    return _adults.NCII


# ------------------------------------------------- templates page (v0.4.40)
# Owner-confirmed first-cut list (README): 8 editable starting-point letters
# the user fills in and sends THEMSELVES. Consent-first like everything else
# here: pure text generation, no mail API, no form post, nothing scheduled —
# the app cannot send even if it wanted to. Not per-profile (no stored state,
# nothing to gate); the engine is shared with the Adults page's letters.
def _tpl_dict(k) -> dict:
    return {"key": k.key, "title": k.title, "when": k.when, "send_hint": k.send_hint,
            "fields": [{"key": f[0], "label": f[1], "placeholder": f[2], "multiline": f[3]}
                       for f in k.fields], "footer": k.footer}


@app.get("/api/templates")
def templates_list():
    """The catalog in one call so the page renders in one paint."""
    from . import templates as T
    return {"templates": [_tpl_dict(k) for k in T.TEMPLATES.values()]}


@app.post("/api/templates/render")
def templates_render(payload: dict | None = Body(default=None)):
    """Render a starting-point letter. PURE — ValueError -> 400 with the
    missing-field list; the UI shows it and the user completes the form."""
    from . import templates as T
    payload = payload or {}
    try:
        return T.render_template(str(payload.get("kind") or ""),
                                 payload.get("fields") or {},
                                 str(payload.get("recipient") or ""))
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.post("/api/dbcrypto/lock")
def dbcrypto_lock():
    try:
        store.lock()
    except ValueError as e:
        raise HTTPException(400, str(e))
    return {"enabled": True, "unlocked": False}


@app.post("/api/dbcrypto/disable")
def dbcrypto_disable():
    try:
        store.disable()
    except ValueError as e:
        raise HTTPException(400, str(e))
    # B18: report what ACTUALLY happened instead of hardcoded false/false —
    # with a machine key present the DB is re-sealed under Tier 1 and STAYS
    # unlocked (enabled/unlocked remain true); only the legacy no-key case
    # ends truly plain (tier null).
    return {"enabled": store.crypto_enabled(), "unlocked": store.is_unlocked(),
            "tier": store.crypto_tier()}


@app.post("/api/dbcrypto/change")
def dbcrypto_change(payload: dict = Body(default={})):
    pp = (payload.get("passphrase") or "").strip()
    if len(pp) < 8:  # S7-min fix (2026-12-17): was 4 — trivially brute-forceable
        raise HTTPException(400, "choose a passphrase of at least 8 characters")
    try:
        store.change_passphrase(pp)
    except ValueError as e:
        raise HTTPException(400, str(e))
    store.mark_setup_complete("enabled")  # E8: Tier-2 already in active use
    return {"enabled": True, "unlocked": True}


@app.get("/api/setup")
def api_setup():
    """E8 (D4-1 / Amendment 2): first-run encryption setup prompt state.

    The prompt shows exactly once — until the user enables Tier-2 (passphrase
    PQ sealing) or skips it. Tier-1 (machine-key) encryption is always on, so
    the DB is never plaintext at rest; the prompt offers the PASSPHRASE layer.
    A locked DB at startup means Tier-2 is already in effect (Tier-1
    auto-unlocks), and db_lock_guard answers 423 before this handler runs —
    nothing to ask in that state."""
    meta = store.get_meta()
    return {
        "prompt": not meta.get("setup_complete_v1"),
        "choice": meta.get("setup_choice"),
        "encryption": {"enabled": store.crypto_enabled(),
                       "unlocked": store.is_unlocked()},
    }


@app.post("/api/setup/complete")
def api_setup_complete(payload: dict = Body(default={})):
    """E8: record the first-run choice. action='enable' seals/upgrades to
    Tier-2 under the given passphrase (min 8, S7-min); action='skip' just
    dismisses (Settings → Data & storage keeps the full enable flow).
    Last choice wins — re-POSTing is harmless and idempotent."""
    action = (payload.get("action") or "").strip()
    if action not in ("enable", "skip"):
        raise HTTPException(400, "action must be 'enable' or 'skip'")
    if action == "enable":
        pp = (payload.get("passphrase") or "").strip()
        if len(pp) < 8:  # S7-min
            raise HTTPException(400, "choose a passphrase of at least 8 characters")
        try:
            store.enable_or_upgrade(pp)
        except ValueError as e:
            raise HTTPException(400, str(e))
    store.mark_setup_complete("enabled" if action == "enable" else "skipped")
    return {"prompt": False,
            "choice": "enabled" if action == "enable" else "skipped"}


def _sidecars() -> list[Path]:
    return [Path(store.db_path + s) for s in ("-wal", "-shm")]


@app.post("/api/export")
def export_backup(payload: dict = Body(default={})):
    passphrase = (payload.get("passphrase") or "").strip() or None
    try:
        # encrypted mode: the real SQLite file is the hidden live work copy
        path, manifest = build_backup(DATA_DIR, passphrase, db_path=store.live_db_path)
        # Roadmap #4: Home shows backup recency — record it at creation time.
        store.set_config("__backup", {"at": _ts()}, "global")
    except ValueError as e:
        raise HTTPException(400, str(e))
    except ImportError:
        raise HTTPException(500, "Encrypted export needs the 'cryptography' package — pip install cryptography")

    def cleanup(p: Path = path):
        try:
            p.unlink()
        except OSError:
            pass
        shutil.rmtree(p.parent, ignore_errors=True)

    fname = f"lethean-backup-{time.strftime('%Y%m%d-%H%M')}.lethean"
    return FileResponse(path, filename=fname, media_type="application/octet-stream",
                        background=BackgroundTask(cleanup),
                        headers={"X-Backup-Counts": json.dumps(manifest.get("counts", {}))})


MAX_IMPORT_BYTES = 256 * 1024 * 1024  # audit F-010 (round A): hard cap on the upload read


@app.post("/api/import")
async def import_backup(file: UploadFile = File(...), passphrase: str = Form("")):
    # F-010: chunked read with a hard cap — `await file.read()` slurped the whole
    # upload into RAM, so one oversized POST was an OOM. Paired with the zip-bomb
    # guard in backup.open_backup (F-015).
    chunks = []
    total = 0
    while chunk := await file.read(1024 * 1024):
        total += len(chunk)
        if total > MAX_IMPORT_BYTES:
            raise HTTPException(413, "backup file too large (max 256 MiB)")
        chunks.append(chunk)
    data = b"".join(chunks)
    try:
        tmpdir, manifest = open_backup(data, (passphrase or "").strip() or None)
    except ValueError as e:
        raise HTTPException(400, str(e))
    new_db = tmpdir / BACKUP_DB
    try:
        # validate + forward-migrate the incoming DB before touching anything live
        from .storage import SCHEMA
        probe = sqlite3.connect(str(new_db))
        probe.row_factory = sqlite3.Row  # B20: _migrate reads rows by NAME — the
        # store's own connection sets this; a bare probe returned tuples and
        # TypeError'd inside _migrate (second layer of the same baseline bug).
        try:
            probe.executescript(SCHEMA)
            # B20: call through the INSTANCE — `Store._migrate(probe)` bound the
            # connection to `self` and 500'd on every import since the baseline.
            store._migrate(probe)
            n_profiles = probe.execute("SELECT COUNT(*) FROM profiles").fetchone()[0]
            if not n_profiles:
                raise ValueError("backup has no profiles")
        finally:
            probe.close()

        with store._lock:  # every _conn() call holds this lock — none are open here
            store.swap_in_new_db(new_db)
            for sub in ("archive", "network/scans"):
                live = DATA_DIR / sub
                if live.exists():
                    shutil.rmtree(live, ignore_errors=True)
                src_dir = tmpdir / sub
                if src_dir.exists():
                    shutil.copytree(src_dir, live)
            # B20: a leftover `pre.unlink(...)` line here referenced a variable
            # that only exists inside swap_in_new_db (which already drops the
            # .pre-import safety copy itself) — NameError on every import.
        _status_cache.clear()
        # B22 (v0.4.43): the import stripped the machine-local rows (consent,
        # UA identity, auto-run pref) — push the reset identity into browser.py
        # NOW so the running server stops signing with the backup's machine's
        # fingerprint instead of waiting for a restart.
        _apply_netid()
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)
    return {"restored_at": manifest.get("created_at"), "counts": manifest.get("counts", {}),
            "profiles": n_profiles}


@app.post("/api/nuke")
def nuke_db(payload: dict = Body(default={})):
    keep_archives = bool(payload.get("keep_archives", False))
    from .storage import SCHEMA
    with store._lock:
        counts = _backup_counts()
        target = Path(store.live_db_path)
        for sc in (target.parent / (target.name + s) for s in ("-wal", "-shm")):
            sc.unlink(missing_ok=True)
        target.unlink(missing_ok=True)
        store._close_shared_conn()  # P2: the file is gone — the next _conn() must reopen fresh
        if not keep_archives:
            shutil.rmtree(ARCHIVE_DIR, ignore_errors=True)
            shutil.rmtree(NET_ARCHIVE_DIR, ignore_errors=True)
        with store._conn() as c:  # fresh empty schema + default profile (commits on exit)
            c.executescript(SCHEMA)
            store._migrate(c)  # B20: instance call — class-style 500'd on every nuke
        if store.crypto is not None:
            store._seal_now()  # keep encryption enabled across the wipe
    _status_cache.clear()
    return {"wiped": counts, "keep_archives": keep_archives}


# ------------------------------------------------- per-device port scan (round 55 batch 1, item 4)
@app.post("/api/network/port-scan")
def network_port_scan(payload: dict | None = Body(default=None)):
    """Opt-in TCP connect deep-dive on one device. Noisier than ARP sweeps,
    so this stays a deliberate click (consent gate: lan_scan). Returns which
    ports are open/closed for the given IP + port list."""
    _require_consent("lan_scan")
    payload = payload or {}
    ip = (payload.get("ip") or "").strip()
    ports = payload.get("ports") or [22, 80, 443, 8080, 3389, 5432, 3306]
    if not ip:
        raise HTTPException(400, "ip required")
    try:
        ipaddress.ip_address(ip)  # validate
    except ValueError:
        raise HTTPException(400, "invalid ip")
    
    open_ports = []
    closed_ports = []
    for port in ports:
        try:
            port = int(port)
        except (TypeError, ValueError):
            continue  # junk port entry — skip it, don't count it anywhere
        if not (1 <= port <= 65535):
            continue
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(1.0)
                result = s.connect_ex((ip, port))
            if result == 0:
                open_ports.append(port)
            else:
                closed_ports.append(port)
        except OSError:  # connect-level failure = closed/unreachable. Narrowed from
            # Exception (audit F-005): a broad catch swallowed the NameError from a
            # missing module-level import and reported EVERY port closed for months.
            closed_ports.append(port)
    
    return {"ip": ip, "open_ports": sorted(open_ports), "closed_ports": sorted(closed_ports)}


# ------------------------------------------------- home-domain lookups (round 55 batch 2, item 6)
@app.post("/api/footprint/domain-lookup")
def footprint_domain_lookup(payload: dict | None = Body(default=None)):
    """Home-domain exposure: what subdomains + open Elasticsearch indices exist
    on the user's domain? This is the complement to the public-IP Shodan lookup
    (item 6 from the OSINT survey: 'what's on YOUR domain?').
    
    Owner policy: never automatic, always an explicit confirm (same door as the
    public-IP check). The domain is sent to Certificate Transparency logs
    (crt.sh) to discover subdomains, and we probe for open Elasticsearch indices
    on common subdomain patterns. Results are shown once and never stored.
    """
    if not (payload or {}).get("confirm"):
        raise HTTPException(400, "this sends your domain to a third party — the caller must confirm explicitly")
    domain = (payload.get("domain") or "").strip().lower()
    if not domain or "." not in domain:
        raise HTTPException(400, "domain required (e.g., example.com)")
    
    out = {"domain": domain, "subdomains": [], "elasticsearch": []}
    
    # --- crt.sh: Certificate Transparency log search for subdomains
    try:
        r = httpx.get(f"https://crt.sh/?q=%25.{domain}&output=json",
                      headers={"User-Agent": _browser.user_agent()}, timeout=20)
        if r.status_code == 200:
            certs = r.json() or []
            # Extract unique subdomains (crt.sh returns one row per cert)
            subs = set()
            for cert in certs:
                name = (cert.get("name_value") or "").strip()
                if name and name.endswith(domain) and name != domain:
                    subs.add(name)
                # Also check the 'common_name' field
                cn = (cert.get("common_name") or "").strip()
                if cn and cn.endswith(domain) and cn != domain:
                    subs.add(cn)
            out["subdomains"] = sorted(subs)[:50]  # cap at 50 to avoid huge responses
    except Exception as e:  # noqa: BLE001 — one engine's failure never kills the rest
        out["subdomains_error"] = type(e).__name__
    
    # --- Elasticsearch: probe common subdomain patterns for open indices
    # (this is a best-effort check; most domains won't have ES exposed)
    es_patterns = ["es", "elasticsearch", "search", "kibana", "es01", "es02"]
    for pattern in es_patterns:
        subdomain = f"{pattern}.{domain}"
        try:
            # Try the ES _cat/indices endpoint (often open on misconfigured servers)
            r = httpx.get(f"http://{subdomain}:9200/_cat/indices?format=json",
                          headers={"User-Agent": _browser.user_agent()}, timeout=3)
            if r.status_code == 200:
                indices = r.json() or []
                if isinstance(indices, list) and indices:
                    out["elasticsearch"].append({
                        "subdomain": subdomain,
                        "index_count": len(indices),
                        "sample_indices": [i.get("index", "") for i in indices[:5]]
                    })
        except Exception:  # noqa: BLE001 — timeout/connection refused is expected for most domains
            pass
    
    return out


# ------------------------------------------------- video metadata extraction (round 55 batch 2 item 10)
@app.get("/api/archives/video-metadata")
def archives_video_metadata(platform: str, base: str = ""):
    """EXIF/GPS exposure check for the video files of one archive bundle.

    `base` is the bundle base name (the .json filename minus its extension);
    media files are prefixed with it, so this scans exactly that bundle's clips
    (empty base = every video in the platform's media folder, capped).
    Returns {files: [{file, gps_lat?, gps_lon?, device?, timestamp?}, ...],
    gps_count}. Detection-only: the point is to surface that archived videos
    still carry GPS/device metadata — strip it before sharing.
    """
    from .archive import scan_bundle_videos
    files = scan_bundle_videos(str(ARCHIVE_DIR), platform, base)
    return {"files": files,
            "gps_count": sum(1 for f in files if f.get("gps_lat") is not None)}
