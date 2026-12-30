"""lethean-cli — the terminal front-end for Lethean (v0.4.30, the last roadmap item).

A thin wrapper over the SAME JSON API the UI uses, so features can never
drift between the two: every command is an HTTP call to a running server
(default http://127.0.0.1:4040). When the server is not running the command
fails honestly with the start instructions — nothing is started in the
background implicitly. `python lethean.py serve` runs it in the foreground on purpose.

Consent-first survives the trip to the terminal: `delete` asks for a
type-to-confirm unless --yes is passed explicitly, and `network` refuses
with the server's own consent message when the LAN scan was never enabled.

Name note: the CLI module is `lethean.cli`, invoked as `python lethean.py`;
the Lethean rename (v0.5.0, name locked) renames this to `lethean` along
with everything else.

Usage examples:
  python lethean.py platforms
  python lethean.py scan x --keyword cringe --json
  python lethean.py delete x --keyword email --archive --yes
  python lethean.py network --json
  python lethean.py export --out backup.letheanz --passphrase "long enough"
  python lethean.py update --force
  python lethean.py serve --port 4040
"""
import argparse
import json as _json
import os
import subprocess
import sys
import time

from . import DEFAULT_PORT  # noqa: E402 — single defining port constant
DEFAULT_URL = f"http://127.0.0.1:{DEFAULT_PORT}"


class LetheanError(Exception):
    """Any failure the CLI reports honestly instead of raising."""


# ---------------------------------------------------------------- transport
def _client(url):
    try:
        import httpx
    except ImportError:  # pragma: no cover — httpx is a core dependency
        raise LetheanError("httpx is missing — install the requirements first")
    return httpx


def _call(a, method, path, body=None, timeout=30.0):
    """One JSON call to the running app. No Origin header is sent — the
    server's CSRF guard explicitly admits non-browser clients (S1 comment)."""
    httpx = _client(a.url)
    sep = "&" if "?" in path else "?"
    if a.profile:
        path = f"{path}{sep}profile={a.profile}"
    try:
        r = httpx.request(method, a.url + path, json=body, timeout=timeout)
    except httpx.HTTPError as e:
        raise LetheanError(f"could not reach the app at {a.url} ({str(e)[:80]}) — "
                         f"start it first:  python run.py   (or: python lethean.py serve)")
    if r.status_code >= 400:
        try:
            detail = r.json().get("detail") or r.json().get("error") or r.text[:160]
        except Exception:  # noqa: BLE001
            detail = r.text[:160]
        raise LetheanError(f"HTTP {r.status_code}: {detail}")
    try:
        return r.json()
    except Exception:  # noqa: BLE001
        raise LetheanError("the server answered something that is not JSON")


# ---------------------------------------------------------------- output
def _emit(a, data):
    if a.json:
        print(_json.dumps(data, ensure_ascii=False, indent=1))


def _table(headers, rows, cap=64):
    if not rows:
        print("(nothing)")
        return
    cells = [[(str(c)[:cap] + "…") if len(str(c)) > cap else str(c) for c in row]
             for row in rows]
    widths = [max(len(headers[i]), *(len(r[i]) for r in cells)) for i in range(len(headers))]
    line = "  ".join(h.ljust(widths[i]) for i, h in enumerate(headers))
    print(line)
    print("  ".join("-" * w for w in widths))
    for r in cells:
        print("  ".join(c.ljust(widths[i]) for i, c in enumerate(r)))


def _snippet(it, n=70):
    s = (it.get("text") or it.get("url") or "").replace("\n", " ").strip()
    return s[:n] + ("…" if len(s) > n else "")


# ---------------------------------------------------------------- commands
def cmd_version(a):
    from . import __version__
    if a.json:
        out = {"local": __version__}
        try:
            out["server"] = _call(a, "GET", "/api/version").get("version")
        except LetheanError:
            out["server"] = None
        print(_json.dumps(out))
        return 0
    print(f"lethean (local) {__version__}")
    try:
        print(f"server          {_call(a, 'GET', '/api/version').get('version')} at {a.url}")
    except LetheanError as e:
        print(f"server          not reachable — {e}")
    return 0


def cmd_serve(a):
    """Foreground server — the same run.py discipline (instance lock, seal on
    exit, SIGTERM handling), started as a subprocess so nothing is duplicated."""
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    run_py = os.path.join(root, "run.py")
    if not os.path.exists(run_py):
        raise LetheanError(f"run.py not found next to the package ({root}) — "
                         "start the server from the project folder")
    env = dict(os.environ)
    env.setdefault("PORT", str(a.port))
    return subprocess.call([sys.executable, run_py], env=env, cwd=root)


def cmd_platforms(a):
    d = _call(a, "GET", "/api/platforms")
    plats = d.get("platforms") if isinstance(d, dict) else d
    plats = plats or []
    if a.json:
        _emit(a, plats)
        return 0
    rows = [(p.get("name"), p.get("display_name") or "",
             "yes" if (p.get("status") or {}).get("authenticated") else "no",
             (p.get("status") or {}).get("who") or "",
             (p.get("counts") or {}).get("total", 0))
            for p in plats if (not a.connected) or (p.get("status") or {}).get("authenticated")]
    _table(["platform", "name", "connected", "who", "items"], rows)
    print(f"\n{len(rows)} platform(s)" + (" connected" if a.connected else ""))
    return 0


def cmd_status(a):
    d = _call(a, "GET", "/api/dashboard")
    if a.json:
        _emit(a, d)
        return 0
    items = d.get("items") or {}
    br = d.get("brokers") or {}
    fp = d.get("footprint") or {}
    print(f"items      {items.get('total', 0)} stored · {items.get('present', items.get('still_present', 0))} present · {items.get('removed', 0)} removed")
    print(f"brokers    {br.get('submitted', 0)} submitted · {br.get('confirmed', 0)} confirmed · {br.get('pending', 0)} pending")
    print(f"footprint  {fp.get('total', fp.get('hits', 0))} hit(s)" if isinstance(fp, dict) and fp else f"footprint  {fp}")
    jobs = [j for j in (d.get("jobs") or []) if j.get("state") in ("running", "queued")]
    print(f"jobs       {len(jobs)} running/queued" + (f" — e.g. #{jobs[0].get('id')} {jobs[0].get('platform')}" if jobs else ""))
    return 0


def _filter(a):
    return {"keywords": a.keyword, "since": a.since, "until": a.until,
            "types": [a.kind] if a.kind else None}


def cmd_scan(a):
    d = _call(a, "POST", f"/api/{a.platform}/scan",
              {"filter": _filter(a), "cap": a.cap}, timeout=max(60.0, a.cap * 0.2))
    if a.json:
        _emit(a, d)
        return 0
    items = d.get("items") or []
    print(f"{len(items)} of {d.get('scanned', '?')} scanned match"
          + ("  (cap reached — narrow the filter)" if d.get("truncated") else ""))
    _table(["seen", "kind", "content"],
           [( (it.get('created_at') or it.get('first_seen') or '')[:10],
              it.get('kind') or '', _snippet(it)) for it in items])
    return 0


def cmd_items(a):
    q = f"/api/{a.platform}/items?limit={a.limit}"
    if a.status:
        q += f"&status={a.status}"
    if a.kind:
        q += f"&kind={a.kind}"
    rows = _call(a, "GET", q)
    if a.json:
        _emit(a, rows)
        return 0
    _table(["seen", "kind", "status", "content"],
           [((it.get('first_seen') or '')[:10], it.get('kind') or '',
              it.get('status') or '', _snippet(it)) for it in rows])
    return 0


def cmd_delete(a):
    if not a.yes:
        if not sys.stdin.isatty():
            raise LetheanError("refusing to delete without confirmation — "
                             "pass --yes to confirm non-interactively")
        typed = input(f"Type '{a.platform}' to confirm the delete job: ").strip()
        if typed != a.platform:
            raise LetheanError("confirmation did not match — nothing was deleted")
    job = _call(a, "POST", f"/api/{a.platform}/delete",
                {"filter": _filter(a), "action": a.action, "archive": a.archive,
                 "replace_text": a.replace})
    jid = job.get("job_id")
    if a.json and not a.wait:
        _emit(a, job)
        return 0
    print(f"job #{jid} started — polling…")
    deadline = time.time() + 600
    row = {"id": jid}
    while time.time() < deadline:
        row = _call(a, "GET", f"/api/jobs/{jid}")
        if row.get("state") not in ("running", "queued"):
            break
        time.sleep(1.5)
    if a.json:
        _emit(a, row)
    else:
        print(f"job #{jid}: {row.get('state')} — {row.get('done', '?')}/{row.get('total', '?')} done"
              + (f", {row.get('errors')} error(s)" if row.get("errors") else ""))
        if row.get("state") in ("running", "queued"):
            print("still running after 10 min — follow it with:  python lethean.py jobs")
    return 0 if row.get("state") not in ("failed", "error", "cancelled") else 1


def cmd_jobs(a):
    rows = _call(a, "GET", f"/api/jobs?limit={a.limit}")
    rows = rows.get("jobs") if isinstance(rows, dict) else rows
    if a.json:
        _emit(a, rows)
        return 0
    _table(["id", "platform", "state", "done", "errors", "started"],
           [(j.get("id"), j.get("platform"), j.get("state"),
             f"{j.get('done', '?')}/{j.get('total', '?')}", j.get("errors", 0),
             (j.get("started_at") or "")[:16]) for j in (rows or [])])
    return 0


def cmd_history(a):
    rows = _call(a, "GET", f"/api/history?limit={a.limit}")
    rows = rows.get("history") if isinstance(rows, dict) else rows
    if a.platform:
        rows = [r for r in (rows or []) if r.get("platform") == a.platform]
    if a.json:
        _emit(a, rows)
        return 0
    _table(["when", "platform", "status", "snippet"],
           [((r.get("at") or r.get("created_at") or "")[:16], r.get("platform"),
              r.get("status"), _snippet({"text": r.get("text_snippet")}))
            for r in (rows or [])])
    return 0


def cmd_brokers(a):
    d = _call(a, "GET", "/api/brokers")
    rows = d.get("brokers") or []
    if a.q:
        ql = a.q.lower()
        rows = [b for b in rows if ql in (b.get("name") or "").lower()
                or ql in (b.get("key") or "").lower()]
    if a.json:
        _emit(a, rows)
        return 0
    _table(["key", "name", "methods", "status"],
           [(b.get("key"), b.get("name"), ",".join(b.get("methods") or [])[:24],
             b.get("status") or "pending") for b in rows], cap=40)
    print(f"\n{len(rows)} broker(s) — region: {d.get('region', '?')}")
    return 0


def cmd_broker_submit(a):
    r = _call(a, "POST", f"/api/brokers/{a.key}/submit", {}, timeout=60)
    if a.json:
        _emit(a, r)
    else:
        print(_json.dumps(r, ensure_ascii=False, indent=1)[:800])
    return 0


def cmd_network(a):
    d = _call(a, "POST", "/api/network/scan", {"subnet": a.subnet}, timeout=180)
    if a.json:
        _emit(a, d)
        return 0
    devs = d.get("devices") or []
    print(f"{len(devs)} device(s) — {d.get('new_devices', 0)} new")
    _table(["ip", "mac", "name", "vendor"],
           [(dv.get("ip"), dv.get("mac"), dv.get("label") or dv.get("name") or "",
             dv.get("vendor") or "") for dv in devs], cap=32)
    return 0


_BASE = DEFAULT_URL   # kept in sync with --url by cmd_export; _call_raw seam


class _RawCM:
    """Context-manager wrapper around one streaming POST (the export download).
    Kept as a class (not contextlib) so the module needs no extra imports and
    tests can swap _call_raw for a fake download."""

    def __init__(self, method, path, body=None, timeout=600.0):
        self._method, self._path, self._body, self._timeout = method, path, body, timeout
        self._client = self._resp = None

    def __enter__(self):
        httpx = _client(_BASE)
        self._client = httpx.Client(timeout=self._timeout)
        self._resp = self._client.stream(self._method, _BASE + self._path, json=self._body)
        return self._resp.__enter__()

    def __exit__(self, *exc):
        try:
            self._resp.__exit__(*exc)
        finally:
            self._client.__exit__(*exc)


def _call_raw(method, path, body=None, timeout=600.0):
    """Streaming export POST as a context manager — the seam regression_au.py
    replaces with a fake download (no server, no bytes on disk)."""
    return _RawCM(method, path, body, timeout)


def cmd_export(a):
    global _BASE
    _BASE = a.url
    body = {"include_media": not a.no_media, "include_credentials": a.credentials}
    if a.passphrase:
        body["passphrase"] = a.passphrase
    prof = a.profile or "default"
    try:
        with _call_raw("POST", f"/api/profiles/{prof}/export", body, 600.0) as r:
            if r.status_code >= 400:
                r.read()
                try:
                    detail = r.json().get("detail") or r.text[:160]
                except Exception:  # noqa: BLE001
                    detail = r.text[:160]
                raise LetheanError(f"HTTP {r.status_code}: {detail}")
            out = a.out
            if not out:
                cd = r.headers.get("content-disposition") or ""
                marker = "filename=\""
                ext = ".letheanz" if a.passphrase else ".zip"
                out = (cd.split(marker)[1].split('"')[0]
                       if marker in cd else f"{prof}-export{ext}")
            n = 0
            with open(out, "wb") as f:
                for chunk in r.iter_bytes(65536):
                    f.write(chunk)
                    n += len(chunk)
    except LetheanError:
        raise
    except Exception as e:  # noqa: BLE001 — transport failures become one honest message
        raise LetheanError(f"export failed: {str(e)[:120]}")
    if a.json:
        print(_json.dumps({"ok": True, "path": out, "bytes": n}))
    else:
        print(f"exported {n / 1024 / 1024:.1f} MB → {out}")
    return 0


def cmd_update(a):
    d = _call(a, "GET", "/api/update/check" + ("?force=1" if a.force else ""), timeout=30)
    if a.json:
        _emit(a, d)
        return 0 if d.get("ok") else 1
    if not d.get("ok"):
        print(f"couldn't check: {d.get('error')}")
        return 1
    print(f"this install:  v{d.get('current')}")
    print(f"latest release: v{d.get('latest')}  ({d.get('published_at') or 'unknown date'})")
    if d.get("available"):
        print(f"UPDATE AVAILABLE — {d.get('url')}")
        notes = (d.get("notes") or "").strip()
        if notes:
            print("\nrelease notes (truncated):\n" + notes[:600])
        return 2
    print("up to date")
    return 0


# ---------------------------------------------------------------- parser
def build_parser():
    p = argparse.ArgumentParser(
        prog="lethean",
        description="Lethean from the terminal — a thin wrapper over the "
                    "same JSON API the UI uses. The server must be running "
                    "(python run.py, or: python lethean.py serve).")
    p.add_argument("--url", default=DEFAULT_URL, help=f"app URL (default {DEFAULT_URL})")
    p.add_argument("--profile", default="", help="profile name (default: the server's default)")
    p.add_argument("--json", action="store_true", help="machine-readable JSON out")
    sub = p.add_subparsers(dest="cmd", required=True)

    # --json/--url/--profile also work AFTER the subcommand (`python lethean.py update --json`).
    # SUPPRESS keeps the subparser from clobbering a value set before it:
    # `python lethean.py --json update` sets it on the main parser, the subparser only
    # writes when the flag is actually present there.
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--url", default=argparse.SUPPRESS)
    common.add_argument("--profile", default=argparse.SUPPRESS)
    common.add_argument("--json", action="store_true", default=argparse.SUPPRESS)

    def add(name, **kw):
        return sub.add_parser(name, parents=[common], **kw)

    s = add("version", help="local (and, if reachable, server) version")
    s.set_defaults(fn=cmd_version)

    s = add("serve", help="run the server in the foreground")
    s.add_argument("--port", default=str(DEFAULT_PORT))
    s.set_defaults(fn=cmd_serve)

    s = add("platforms", help="list connectors and their state")
    s.add_argument("--connected", action="store_true", help="only connected accounts")
    s.set_defaults(fn=cmd_platforms)

    s = add("status", help="one-screen app overview")
    s.set_defaults(fn=cmd_status)

    def filt(sp):
        sp.add_argument("--keyword", default=None)
        sp.add_argument("--kind", default=None)
        sp.add_argument("--since", default=None)
        sp.add_argument("--until", default=None)

    s = add("scan", help="scan a platform and preview matches")
    s.add_argument("platform")
    filt(s)
    s.add_argument("--cap", type=int, default=300)
    s.set_defaults(fn=cmd_scan)

    s = add("items", help="list stored items of a platform")
    s.add_argument("platform")
    s.add_argument("--limit", type=int, default=50)
    s.add_argument("--status", default=None)
    s.add_argument("--kind", default=None)
    s.set_defaults(fn=cmd_items)

    s = add("delete", help="queue a cleanup job (asks to confirm unless --yes)")
    s.add_argument("platform")
    filt(s)
    s.add_argument("--action", default="delete", choices=["delete", "edit", "dry_run"])
    s.add_argument("--archive", action="store_true", help="keep a local archive copy")
    s.add_argument("--replace", default=None, help="replacement text for action=edit")
    s.add_argument("--yes", action="store_true", help="skip the interactive confirmation")
    s.add_argument("--wait", action="store_true",
                   help="with --json: poll the job to completion instead of printing it immediately")
    s.set_defaults(fn=cmd_delete)

    s = add("jobs", help="recent cleanup jobs")
    s.add_argument("--limit", type=int, default=20)
    s.set_defaults(fn=cmd_jobs)

    s = add("history", help="recent removals/edits")
    s.add_argument("--limit", type=int, default=50)
    s.add_argument("--platform", default=None)
    s.set_defaults(fn=cmd_history)

    s = add("brokers", help="data-broker list and opt-out status")
    s.add_argument("--q", default=None, help="filter by name/key substring")
    s.set_defaults(fn=cmd_brokers)

    s = add("broker-submit", help="submit one broker opt-out (same door as the UI)")
    s.add_argument("key")
    s.set_defaults(fn=cmd_broker_submit)

    s = add("network", help="LAN scan (needs the one-time consent in the app)")
    s.add_argument("--subnet", default=None)
    s.set_defaults(fn=cmd_network)

    s = add("export", help="offline export of one profile")
    s.add_argument("--out", default=None, help="output file (default: from the server)")
    s.add_argument("--passphrase", default=None, help="seal with this passphrase (min 8)")
    s.add_argument("--no-media", action="store_true")
    s.add_argument("--credentials", action="store_true")
    s.set_defaults(fn=cmd_export)

    s = add("update", help="check GitHub Releases for a new version")
    s.add_argument("--force", action="store_true", help="bypass the server-side cache")
    s.set_defaults(fn=cmd_update)
    return p


def main(argv=None):
    a = build_parser().parse_args(argv)
    try:
        return a.fn(a) or 0
    except LetheanError as e:
        print(f"lethean: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
