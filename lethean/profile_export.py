"""E7 — per-profile offline export ("last-chance archive") + B3 file sweep.

build_export()      one navigable file per profile: a ZIP (.zip) or PQ-sealed
                    .letheanz (SDPE1: ML-KEM-768 + X25519 + AES-256-GCM — the
                    same scheme as the database) containing EVERYTHING ever
                    stored for that profile:
                      * human layer — self-contained HTML pages (zero external
                        dependencies, works offline via file://, client-side
                        filter box), media files linked/embedded inline
                      * machine layer — full-fidelity JSON (profile.json plus
                        per-section dumps) for future import tooling
                      * harvested cleanup bundles (JSON/HTML/enc + media)
                      * credentials ONLY as vault-encrypted blobs (never
                        plaintext) + the vault key wrapped for the destination

purge_profile_files()  the B3 half: delete every file attributable to a
                    profile's jobs (bundles + their media) so a full profile
                    delete leaves nothing profile-related on disk.

Policy (owner-approved — authoritative):
  * credentials are ALWAYS included as vault-encrypted VLT1 blobs so any
    export is import-compatible. The vault key is wrapped: sealed exports keep
    it inside the SDPE1 seal (protected by the export passphrase); plain
    exports wrap it under a fresh per-export random key stored IN the file —
    that is format-level obfuscation, NOT cryptography. The plain zip itself
    is the secret; the sealed .letheanz is the recommended last-chance format.
  * the browsable credentials page is generated for sealed exports (they are
    password-protected) and for plain exports only when the user ticks the
    checkbox. It lists platforms and blob fingerprints — it NEVER renders
    credential values, masked or otherwise.
  * media is ON by default (Amendment 1); include_media=False keeps the JSON
    layer only.
  * identity (name/email/phone/address/handles) is the profile owner's own
    data and IS rendered (it is what the export is about); the HIBP key is
    treated as a credential — never rendered, only present as its vault blob.

Attribution notes (honest limits):
  * bundles are attributed job_id → jobs row; orphan bundles (job row gone)
    cannot be proven to belong to anyone and are left untouched.
  * footprint has a profile column since B4 — rows are taken exactly by
    profile, PLUS any legacy rows still filed under 'default' whose query
    value matches this profile's identity (email/phone/name/handles: precisely
    what scan_identity() searches), so the export is complete either way.
  * legacy bundles (pre per-bundle media naming) match media files by
    item-id stem — best effort, because the old layout shared one media
    folder per platform and overwrote duplicate item ids. New bundles are
    exact (media filenames carry the bundle base).
"""
from __future__ import annotations

import base64
import hashlib
import html
import io
import json
import os
import re
import shutil
import tempfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import __version__, pqcrypto
from .archive import sanitize_media_stem
from .storage import vault_key_for, identity_queries, _WRAP_PLATFORM, IDENTITY_ENTRY_FIELDS  # identity_queries moved to storage (B4 migration uses it); re-exported here for server.py; _WRAP_PLATFORM: S8b keeps the VPK1 recovery-copy row out of exports; IDENTITY_ENTRY_FIELDS: v1.7.0 entries slice for exports

EXPORT_FORMAT = "lethean-profile-export-1"
CRED_WRAP_FORMAT = "lethean-vault-wrap-1"
IDENTITY_KEY = "__identity"   # config platform key used by server._identity (duplicated, not imported: avoids a server<->export import cycle)
IDENTITY_PUBLIC = ("name", "email", "phone", "address", "handles", "auto_rescan")


def _identity_public(ident: dict) -> dict:
    """The export-safe slice of a stored identity (v1.7.0).

    Keeps the legacy flat fields when present (old readers and the entry #1
    mirror) AND the normalized entries list when the profile has one, so a
    multi-identity export round-trips every row. API keys are profile-level and
    never in IDENTITY_PUBLIC — they stay out here exactly as before."""
    pub = {k: ident[k] for k in IDENTITY_PUBLIC if k in ident}
    entries = ident.get("entries")
    if isinstance(entries, list) and entries:
        pub["entries"] = [{k: e.get(k, "") for k in IDENTITY_ENTRY_FIELDS}
                          for e in entries if isinstance(e, dict)]
    return pub
MEDIA_STEM_RE = re.compile(r"^(?P<stem>.+)-(?P<n>\d+)(?P<ext>\.[^.]+)?$")


# ------------------------------------------------------------------ attribution
# identity_queries() lives in lethean.storage now (B4: the storage migration
# needs it) and is re-exported via the import above.


def _rows(store, sql: str, args=()) -> list[dict]:
    with store._conn() as c:
        return [dict(r) for r in c.execute(sql, args).fetchall()]


def _bundle_item_ids(json_path: Path) -> list[str]:
    try:
        payload = json.loads(json_path.read_text(encoding="utf-8"))
        return [sanitize_media_stem(it.get("id", "")) for it in payload.get("items", [])
                if isinstance(it, dict) and it.get("id")]
    except (ValueError, OSError):
        return []


def find_bundles(archive_dir, job_ids) -> list[dict]:
    """Attribute every bundle under archive_dir to the given job ids.

    Returns [{platform, base, job_id, account, meta, dir, files, media}] with
    Path objects; `files` are the bundle's own json/html/enc/meta, `media` the
    files in the platform-wide media/ folder belonging to this bundle (new
    `<base>-` naming, exact; legacy naming matched by item-id stem, best
    effort). Orphan bundles (job row gone) are never attributed.
    """
    root = Path(archive_dir)
    want = {int(j) for j in job_ids}
    out: list[dict] = []
    if not root.is_dir() or not want:
        return out
    for meta_file in sorted(root.glob("*/*.meta.json")):
        try:
            meta = json.loads(meta_file.read_text(encoding="utf-8"))
            jid = int(meta.get("job_id"))
        except (ValueError, OSError, TypeError):
            continue
        if jid not in want:
            continue
        d = meta_file.parent
        platform = str(meta.get("platform") or d.name)
        base = meta_file.name[: -len(".meta.json")]
        files = [p for p in (d / f"{base}.{e}" for e in ("json", "html", "json.enc", "meta.json"))
                 if p.is_file()]
        media: list[Path] = []
        media_dir = d / "media"
        if media_dir.is_dir():
            ids: list[str] | None = None
            for f in sorted(media_dir.iterdir()):
                if not f.is_file():
                    continue
                if f.name.startswith(base + "-"):
                    media.append(f)                      # new naming — exact
                elif not f.name.startswith(f"{platform}-job"):  # not another bundle's
                    if ids is None:
                        ids = _bundle_item_ids(d / f"{base}.json")
                    m = MEDIA_STEM_RE.match(f.name)
                    stem = m.group("stem") if m else os.path.splitext(f.name)[0]
                    if ids and stem in ids:
                        media.append(f)                  # legacy naming — best effort
        out.append({"platform": platform, "base": base, "job_id": jid,
                    "account": meta.get("account") or "", "meta": meta,
                    "dir": d, "files": files, "media": media})
    return out


def _media_stem(fname: str, base: str, platform: str) -> str:
    """Reverse sanitize_media_stem(): recover the item-id stem from a media
    filename so item pages can link their local copies."""
    if fname.startswith(base + "-"):
        rest = fname[len(base) + 1:]
    elif fname.startswith(f"{platform}-job"):
        return ""                     # another bundle's file — never indexed here
    else:
        rest = fname
    m = MEDIA_STEM_RE.match(rest)
    return m.group("stem") if m else os.path.splitext(rest)[0]


def collect(store, archive_dir, profile: str) -> dict:
    """Every row, file reference and blob attributable to one profile."""
    prof = store.get_profile(profile)
    if not prof:
        raise ValueError(f"no such profile {profile!r}")
    ident = store.get_config(IDENTITY_KEY, profile) or {}
    queries = sorted(identity_queries(ident))
    items = _rows(store, "SELECT * FROM items WHERE account=?"
                        " ORDER BY platform, COALESCE(created_at, first_seen) DESC, id DESC",
                  (profile,))
    for it in items:
        try:
            it["extra"] = json.loads(it.pop("extra_json") or "{}")
        except (ValueError, TypeError):
            it["extra"] = {}
    # B4: exact by the profile column, plus legacy 'default'-filed rows matched
    # by this profile's identity query values (delete_profile sweeps the same set).
    if queries:
        qm = ",".join("?" * len(queries))
        foot_sql = f"SELECT * FROM footprint WHERE profile=? OR query IN ({qm})"
        foot_args: list = [profile, *queries]
    else:
        foot_sql = "SELECT * FROM footprint WHERE profile=?"
        foot_args = [profile]
    footprint = _rows(store, foot_sql + " ORDER BY CASE status WHEN 'present' THEN 0 ELSE 1 END,"
                      " last_seen DESC", foot_args)
    return {
        "profile": prof,
        "identity_public": _identity_public(ident),
        "items": items,
        "history": _rows(store, "SELECT * FROM history WHERE account=? ORDER BY id DESC", (profile,)),
        "jobs": _rows(store, "SELECT * FROM jobs WHERE account=? ORDER BY id DESC", (profile,)),
        "runs": _rows(store, "SELECT * FROM runs WHERE profile=? ORDER BY platform, rule_key", (profile,)),
        # S8b: the VPK1 recovery-copy row is machine/passphrase-specific — never export it.
        "configs": _rows(store, "SELECT platform, data FROM config WHERE profile=? AND platform<>? ORDER BY platform",
                          (profile, _WRAP_PLATFORM)),
        "footprint": footprint,
        "brokers": _rows(store, "SELECT * FROM brokers ORDER BY key"),
        "bundles": find_bundles(archive_dir, store.job_ids(profile)),
    }


# ------------------------------------------------------------------ HTML layer
_CSS = """
*{box-sizing:border-box}body{font:14px/1.55 system-ui,-apple-system,'Segoe UI',Roboto,sans-serif;margin:0;background:#14161d;color:#e9ebf2}
.wrap{max-width:1100px;margin:0 auto;padding:22px}
h1{font-size:20px;margin:0 0 4px}h2{font-size:16px;margin:20px 0 6px}
a{color:#7db4ff}a:hover{color:#a8ccff}
.crumbs{font-size:12px;color:#9aa3b5;margin-bottom:14px}
.note{background:#1d2433;border:1px solid #2c3a55;border-left:3px solid #5b8def;padding:8px 12px;border-radius:6px;font-size:13px;color:#c6d2e8;margin:10px 0}
.warn{border-left-color:#e8a33d;background:#2a2317;color:#f0dcb8}
table.st{border-collapse:collapse;width:100%;font-size:13px;margin:8px 0}
table.st th,table.st td{border:1px solid #2a2f3d;padding:5px 8px;text-align:left;vertical-align:top;word-break:break-word}
table.st th{background:#1b1f2a}
table.st tr:nth-child(even) td{background:#171a22}
input.sq{width:100%;max-width:430px;padding:7px 10px;border-radius:8px;border:1px solid #2c3342;background:#0f1117;color:#e9ebf2;margin:6px 0}
.badge{display:inline-block;padding:1px 7px;border-radius:20px;font-size:11px;background:#232a3a;color:#9fb4d8;border:1px solid #303c55}
.badge.del{background:#3a2323;color:#e8a0a0;border-color:#553030}
.badge.edit{background:#33301f;color:#e8d9a0;border-color:#555030}
.badge.ok{background:#1f3323;color:#a0e8b0;border-color:#305530}
.muted{color:#8b93a5;font-size:12px}
details{margin:2px 0}pre{white-space:pre-wrap;word-break:break-word;background:#0f1117;border:1px solid #232838;padding:8px;border-radius:6px;font-size:12px;max-height:420px;overflow:auto}
img.thumb{max-width:96px;max-height:96px;border-radius:6px;border:1px solid #2a2f3d;display:inline-block;margin:2px 4px 2px 0}
.toc a{display:block;padding:5px 0}
code{background:#0f1117;padding:1px 5px;border-radius:4px;font-size:12px}
"""

_JS = """
(function(){var q=document.querySelector('input.sq');if(!q)return;
var rows=document.querySelectorAll('table.st tbody tr');
q.addEventListener('input',function(){var v=q.value.toLowerCase();
for(var i=0;i<rows.length;i++){rows[i].style.display=rows[i].textContent.toLowerCase().indexOf(v)>-1?'':'none';}});})();
"""


def _shell(title: str, crumbs: str, body: str) -> str:
    return ("<!doctype html><html lang='en'><head><meta charset='utf-8'>"
            "<meta name='viewport' content='width=device-width,initial-scale=1'>"
            f"<title>{html.escape(title)}</title><style>{_CSS}</style></head><body>"
            f"<div class='wrap'>{crumbs}{body}</div><script>{_JS}</script></body></html>")


def _crumbs(*links) -> str:
    return "<div class='crumbs'>" + " › ".join(
        f"<a href='{html.escape(h)}'>{html.escape(l)}</a>" for l, h in links) + "</div>"


def _table(headers, rows_html: str) -> str:
    th = "".join(f"<th>{html.escape(h)}</th>" for h in headers)
    return f"<table class='st'><thead><tr>{th}</tr></thead><tbody>{rows_html}</tbody></table>"


def _search() -> str:
    return "<input class='sq' type='search' placeholder='Filter rows… (searches this table)'>"


def _fmt_dt(s) -> str:
    return html.escape((s or "")[:19].replace("T", " ")) or "—"


def _status_badge(s) -> str:
    cls = {"DELETED": "del", "EDITED": "edit", "PRESENT": "ok"}.get((s or "").upper(), "")
    return f"<span class='badge {cls}'>{html.escape(s or '?')}</span>"


def _esc(v) -> str:
    return html.escape("" if v is None else str(v))


# ------------------------------------------------------------------ export build
def build_export(store, data_dir, profile: str, passphrase: str | None = None,
                 include_credentials: bool = False, include_media: bool = True):
    """Build the last-chance archive for one profile.

    Returns (path, manifest). The path is a single file inside a temp dir —
    the caller streams it and deletes it (same contract as /api/export).
    Sealed mode (passphrase ≥ 8 chars) produces a .letheanz: the whole ZIP under
    an SDPE1 PQ seal; the credentials page is included by default there
    (Amendment 2) and the vault key rides inside the seal.
    """
    if passphrase is not None:
        passphrase = str(passphrase).strip() or None
        if passphrase is not None and len(passphrase) < 8:
            raise ValueError("choose a passphrase of at least 8 characters")
    if passphrase:
        include_credentials = True   # sealed = full protected backup (Amendment 2)
    archive_dir = Path(data_dir) / "archive"
    data = collect(store, archive_dir, profile)
    now = datetime.now(timezone.utc)
    stamp = now.strftime("%Y%m%d-%H%M%S")
    root_name = f"profile-{profile}-{stamp}"
    tmp = Path(tempfile.mkdtemp(prefix="lethean_e7_"))
    root = tmp / root_name
    (root / "items").mkdir(parents=True)

    # ---- harvest bundles + copy media, building the item→media index --------
    media_index: dict[str, list[str]] = {}    # "platform|stem" -> relpaths
    bundles_manifest: list[dict] = []
    media_files_n = 0
    for b in data["bundles"]:
        dst = root / "archives" / "bundles" / b["platform"]
        dst.mkdir(parents=True, exist_ok=True)
        copied: list[str] = []
        for f in b["files"]:
            shutil.copy2(f, dst / f.name)
            copied.append(f"archives/bundles/{b['platform']}/{f.name}")
        media_copied: list[str] = []
        if include_media:
            for f in b["media"]:
                mdir = root / "archives" / "media" / b["platform"]
                mdir.mkdir(parents=True, exist_ok=True)
                shutil.copy2(f, mdir / f.name)
                rel = f"archives/media/{b['platform']}/{f.name}"
                media_copied.append(rel)
                media_files_n += 1
                stem = _media_stem(f.name, b["base"], b["platform"])
                if stem:
                    media_index.setdefault(f"{b['platform']}|{stem}", []).append(rel)
        bundles_manifest.append({
            "platform": b["platform"], "job_id": b["job_id"],
            "account": b["account"] or b["meta"].get("account", ""),
            "archived_at": b["meta"].get("archived_at", ""),
            "count": b["meta"].get("count", 0),
            "encrypted": bool(b["meta"].get("encrypted")),
            "files": copied, "media": media_copied,
        })

    counts = {
        "items": len(data["items"]), "history": len(data["history"]),
        "jobs": len(data["jobs"]), "runs": len(data["runs"]),
        "config_rows": len(data["configs"]), "footprint": len(data["footprint"]),
        "brokers": len(data["brokers"]), "bundles": len(bundles_manifest),
        "media_files": media_files_n,
    }
    generated_at = now.isoformat(timespec="seconds")

    # ---- machine layer ------------------------------------------------------
    def _dump(name: str, obj):
        (root / name).write_text(json.dumps(obj, indent=2, ensure_ascii=False, default=str),
                                 encoding="utf-8")

    profile_json = {
        "format": EXPORT_FORMAT, "generated_at": generated_at, "app_version": __version__,
        "profile": data["profile"], "identity_public": data["identity_public"],
        "counts": counts, "items": data["items"], "history": data["history"],
        "jobs": data["jobs"], "runs": data["runs"], "configs": data["configs"],
        "footprint": data["footprint"], "brokers": data["brokers"],
        "bundles": bundles_manifest, "include_media": include_media,
        "sealed": bool(passphrase),
    }
    _dump("profile.json", profile_json)
    for plat in sorted({it["platform"] for it in data["items"]}):
        _dump(f"items/{plat}.json", [it for it in data["items"] if it["platform"] == plat])
    _dump("history.json", data["history"])
    _dump("jobs.json", data["jobs"])
    _dump("runs.json", data["runs"])
    _dump("footprint.json", data["footprint"])
    _dump("brokers.json", data["brokers"])
    # B24 (2026-12-23, found by smoke test_api_surface): `archives/` was only
    # created inside the per-bundle loop above, so exporting a profile with zero
    # bundles crashed here with FileNotFoundError -> HTTP 500.
    (root / "archives").mkdir(parents=True, exist_ok=True)
    _dump("archives/manifest.json", {"generated_at": generated_at, "bundles": bundles_manifest})

    cred_entries = [{"platform": c["platform"], "profile": profile, "data": c["data"]}
                    for c in data["configs"]]
    _dump("credentials.json", {
        "format": "lethean-credentials-1", "generated_at": generated_at,
        "note": ("Vault-encrypted config blobs (VLT1) — never plaintext. Import this "
                 "archive into Lethean to unwrap: the vault key is in "
                 "credentials-vault-key.json, wrapped as described there."),
        "entries": cred_entries,
    })

    # vault-key wrapping (Amendment 2)
    vk = vault_key_for(store.db_path)
    if passphrase:
        key_file = {"format": CRED_WRAP_FORMAT, "mode": "sealed",
                    "vault_key_b64": base64.b64encode(vk).decode(),
                    "note": ("Protected by the SDPE1 post-quantum seal — the passphrase "
                             "that opens this .letheanz is what protects this key.")}
    else:
        wk, nonce = os.urandom(32), os.urandom(12)
        key_file = {"format": CRED_WRAP_FORMAT, "mode": "plain-obfuscated",
                    "wrapper_key_b64": base64.b64encode(wk).decode(),
                    "wrapped_vault_key_b64": base64.b64encode(nonce + AESGCM(wk).encrypt(nonce, vk, None)).decode(),
                    "note": ("Format-level obfuscation, NOT cryptography: the wrapper key "
                             "ships inside this plain archive, so anyone holding the file "
                             "can unwrap it. The file itself is the secret — use a sealed "
                             ".letheanz for real protection.")}
    _dump("credentials-vault-key.json", key_file)

    # ---- human layer ---------------------------------------------------------
    (root / "README.md").write_text(_readme(data, counts, generated_at, bool(passphrase),
                                            include_credentials, include_media),
                                    encoding="utf-8")
    (root / "index.html").write_text(_index_html(data, counts, generated_at, bundles_manifest,
                                                 include_credentials, include_media, bool(passphrase)),
                                     encoding="utf-8")
    (root / "history.html").write_text(
        _shell("History", _crumbs(("Export", "index.html")), _history_body(data)), encoding="utf-8")
    (root / "jobs.html").write_text(
        _shell("Jobs", _crumbs(("Export", "index.html")), _jobs_body(data)), encoding="utf-8")
    (root / "footprint.html").write_text(
        _shell("Footprint", _crumbs(("Export", "index.html")), _footprint_body(data)), encoding="utf-8")
    (root / "brokers.html").write_text(
        _shell("Brokers (global)", _crumbs(("Export", "index.html")), _brokers_body(data)),
        encoding="utf-8")
    (root / "archives" / "manifest.html").write_text(
        _shell("Archives", _crumbs(("Export", "../index.html"), ("Archive bundles", "manifest.html")),
               _archives_body(bundles_manifest)), encoding="utf-8")
    for plat in sorted({it["platform"] for it in data["items"]}):
        page_items = [it for it in data["items"] if it["platform"] == plat]
        (root / "items" / f"{plat}.html").write_text(
            _shell(f"Items — {plat}",
                   _crumbs(("Export", "../index.html"), (f"Items — {plat}", f"{plat}.html")),
                   _items_body(plat, page_items, media_index, include_media)),
            encoding="utf-8")
    if include_credentials:
        (root / "credentials.html").write_text(
            _shell("Credentials", _crumbs(("Export", "index.html")), _credentials_body(data)),
            encoding="utf-8")

    # ---- zip (+ optional PQ seal) --------------------------------------------
    plain = tmp / "_payload.zip"
    with zipfile.ZipFile(plain, "w", zipfile.ZIP_DEFLATED) as z:
        for p in sorted(root.rglob("*")):
            if p.is_file():
                z.write(p, p.relative_to(tmp))
    ext = ".letheanz" if passphrase else ".zip"
    final = tmp / f"{root_name}{ext}"
    if passphrase:
        state = pqcrypto.new_state(passphrase)          # PBKDF2-1M + ML-KEM-768 — seconds
        blob = pqcrypto.seal(plain.read_bytes(), state)
        staged = tmp / "_sealed.tmp"
        staged.write_bytes(blob)
        os.replace(staged, final)
        plain.unlink(missing_ok=True)
    else:
        os.replace(plain, final)
    shutil.rmtree(root, ignore_errors=True)

    manifest = {
        "format": EXPORT_FORMAT, "profile": profile, "generated_at": generated_at,
        "app_version": __version__, "sealed": bool(passphrase),
        "include_media": include_media, "credentials_page": include_credentials,
        "counts": counts, "bytes": final.stat().st_size,
    }
    return final, manifest


def purge_profile_files(archive_dir, job_ids) -> dict:
    """B3: delete every file attributable to these job ids (bundles + media),
    then prune platform/media folders left empty. Orphans are untouched —
    they cannot be proven to belong to the profile being deleted."""
    bundles = find_bundles(archive_dir, job_ids)
    files = nbytes = 0
    dirs = set()
    for b in bundles:
        dirs.add(Path(b["dir"]))
        for f in list(b["files"]) + list(b["media"]):
            try:
                nbytes += f.stat().st_size
                f.unlink()
                files += 1
            except OSError:
                pass
    for d in sorted(dirs, key=lambda p: len(p.parts), reverse=True):
        for sub in (d / "media", d):
            try:
                if sub.is_dir() and not any(sub.iterdir()):
                    sub.rmdir()
            except OSError:
                pass
    return {"bundles": len(bundles), "files": files, "bytes": nbytes}


# ------------------------------------------------------------------ sealed reads
def open_sealed(blob: bytes, passphrase: str) -> bytes:
    """Unseal a .letheanz export → the inner ZIP bytes. ValueError on bad input."""
    plain, _state = pqcrypto.unseal(blob, passphrase)
    return plain


def read_export(path, passphrase: str | None = None) -> zipfile.ZipFile:
    """Open either export flavor as a ZipFile (sealed ones need the passphrase)."""
    data = Path(path).read_bytes()
    if data[:len(pqcrypto.MAGIC)] == pqcrypto.MAGIC:
        if not passphrase:
            raise ValueError("sealed export needs its passphrase")
        data = open_sealed(data, passphrase)
    return zipfile.ZipFile(io.BytesIO(data))


# ------------------------------------------------------------------ page bodies
def _readme(data, counts, generated_at, sealed, include_credentials, include_media) -> str:
    prof = data["profile"]
    cred_policy = (
        "- SEALED (.letheanz): includes the browsable credential page; credential VALUES are "
        "never plaintext anywhere — they ride as vault-encrypted blobs, and the vault key is "
        "protected by the post-quantum seal (the export passphrase)."
        if sealed else
        "- PLAIN (.zip): credential values are NEVER rendered. The credential page is only "
        "generated when the exporter ticked it. Credential blobs are always included "
        "(vault-encrypted); the vault key is wrapped under a per-export random key stored "
        "inside this file — format-level obfuscation, NOT cryptography. The zip itself is "
        "the secret. Re-export sealed (.letheanz) for real protection."
    )
    return f"""# Lethean — offline profile export

Profile: **{prof['name']}** ({prof.get('label') or ''})  
Generated: {generated_at} · app version {_esc(__version__)}  
Format: {EXPORT_FORMAT} · sealed: {'yes (SDPE1 PQ seal)' if sealed else 'no (plain zip)'}

## How to navigate
Open **index.html** in any browser — no server, no internet, no dependencies.
Every table page has a filter box. Local media copies sit under
`archives/media/` and are linked from the item pages and the archive manifest.

## What is inside
- `index.html` — navigator · `profile.json` — full-fidelity machine dump
- `items/<platform>.html|.json` — every item ever stored for this profile (all statuses)
- `history.html|.json`, `jobs.html|.json`, `runs.json` — deletion history, cleanup jobs (with logs), automation state
- `footprint.html|.json` — footprint hits attributed by identity-query match
- `brokers.html|.json` — GLOBAL broker state (shared by all profiles, included for context)
- `credentials.json` + `credentials-vault-key.json` — vault-encrypted config blobs ({cred_policy.splitlines()[0][2:]})
{cred_policy}
- `archives/` — this profile's cleanup bundles: original JSON/HTML(+enc) and the downloaded media files

## Counts
{chr(10).join(f'- {k}: {v}' for k, v in counts.items())}

## Honest limits
- **Footprint** is a shared table until the app's per-profile schema lands; rows here are
  attributed by exact match against this profile's identity values (what the scanner searches).
- **Orphan bundles** (whose job row is already gone) cannot be attributed and are not included.
- **Legacy bundles** (old media naming) are matched by item-id stem — best effort.
- **Restore**: this archive is the last-chance copy. Per-profile import tooling is future
  work; the JSON layer preserves full fidelity for it, and the whole-database .lethean backup
  (Settings → Data & storage) remains the restore path today.
- Network-scan results and the LAN device registry are machine-global, not per-profile, and
  are not part of a profile export.
"""


def _index_html(data, counts, generated_at, bundles_manifest, include_credentials,
                include_media, sealed) -> str:
    prof = data["profile"]
    ident = data["identity_public"]
    # v1.7.0: entries (when present) render as one line per identity; the flat
    # legacy fields are the mirror of entry #1, so they’re skipped to avoid
    # saying the same thing twice. Old exports (no entries) render flat as before.
    entries = [e for e in (ident.get("entries") or []) if isinstance(e, dict)]
    if entries:
        parts = []
        for e in entries:
            vals = " · ".join(f"{html.escape(k)}: {_esc(e.get(k))}"
                              for k in ("name", "email", "phone", "address", "handles")
                              if str(e.get(k) or "").strip())
            lbl = str(e.get("label") or "").strip()
            parts.append(f"<strong>{html.escape(lbl)}</strong> — {vals}" if lbl else vals)
        ident_line = "<br>".join(parts)
    else:
        ident_line = " · ".join(f"{html.escape(k)}: {_esc(v)}" for k, v in ident.items()
                                if k not in ("auto_rescan", "entries") and v)
    ident_line = ident_line or "<span class='muted'>no identity set</span>"
    platforms = sorted({it["platform"] for it in data["items"]})
    plat_rows = "".join(
        f"<tr><td><a href='items/{html.escape(p)}.html'>{html.escape(p)}</a></td>"
        f"<td>{sum(1 for it in data['items'] if it['platform'] == p)}</td></tr>" for p in platforms)
    media_n = sum(len(b["media"]) for b in bundles_manifest)
    body = f"""
<h1>Offline export — {_esc(prof.get('label') or prof['name'])}</h1>
<div class='muted'>profile <code>{_esc(prof['name'])}</code> · generated {_esc(generated_at)} · app v{_esc(__version__)} · {'PQ-SEALED (.letheanz)' if sealed else 'plain (.zip)'}</div>
<div class='note'>Everything Lethean ever stored for this profile, in one navigable folder.
Open any page offline; use the filter box on table pages. Machine-readable twins (.json) sit
beside every page. See README.md for policy and honest limits.</div>
<h2>Identity</h2><div>{ident_line}</div>
<h2>Items ({counts['items']})</h2>
{_search().replace('this table', 'all items') if not platforms else ''}
{_table(['Platform', 'Items'], plat_rows) if platforms else "<div class='muted'>No items were ever stored for this profile.</div>"}
<h2>Sections</h2>
<div class='toc'>
<a href='history.html'>Deletion history — {counts['history']} row(s)</a>
<a href='jobs.html'>Cleanup jobs — {counts['jobs']} (with full logs)</a>
<a href='footprint.html'>Footprint hits — {counts['footprint']} (attributed by identity-query match; shared table until per-profile schema)</a>
<a href='brokers.html'>Data-broker state — {counts['brokers']} row(s) <span class='badge'>GLOBAL — shared by all profiles</span></a>
<a href='archives/manifest.html'>Cleanup bundles — {counts['bundles']} ({counts['media_files'] if include_media else 0} media file(s){'' if include_media else ' — media excluded at export time'})</a>
{'<a href="credentials.html">Credentials page (platforms &amp; fingerprints — values never rendered)</a>' if include_credentials else ''}
<a href='profile.json'>profile.json — full-fidelity machine dump</a>
<a href='README.md'>README.md — what this is, policy, limits</a>
</div>
<div class='note warn'>Runs/automation state ({counts['runs']} row(s)) is in <code>runs.json</code>.
Network-scan results and LAN devices are machine-global and NOT part of a profile export.</div>
"""
    return _shell(f"Export — {prof['name']}", "", body)


def _items_body(platform: str, items: list[dict], media_index: dict, include_media: bool) -> str:
    rows = []
    for it in items:
        safe = sanitize_media_stem(it.get("remote_id"))
        thumbs = ""
        if include_media:
            for rel in media_index.get(f"{platform}|{safe}", [])[:8]:
                href = "../" + rel
                thumbs += (f"<a href='{html.escape(href)}' target='_blank'>"
                           f"<img class='thumb' loading='lazy' src='{html.escape(href)}' alt='media'></a>")
        text = it.get("text") or ""
        shown = html.escape(text[:600]) + ("…" if len(text) > 600 else "")
        url = it.get("url") or ""
        link = (f"<a href='{html.escape(url)}' target='_blank' rel='noopener noreferrer'>"
                f"{html.escape(url[:70])}</a>") if url else ""
        rows.append(
            "<tr>"
            f"<td>{_status_badge(it.get('status'))}</td>"
            f"<td>{_esc(it.get('kind'))}</td>"
            f"<td class='muted'>{_fmt_dt(it.get('created_at') or it.get('first_seen'))}</td>"
            f"<td>{shown}</td><td>{link}</td><td>{thumbs}</td>"
            f"<td class='muted'>{_esc(it.get('remote_id'))}</td></tr>")
    extra = ("<div class='note'>Media files were NOT included in this export "
             "(the exporter chose JSON-only). Remote URLs still work while they live.</div>"
             if not include_media else "")
    return (f"<h1>Items — {_esc(platform)}</h1>"
            f"<div class='muted'>{len(items)} item(s), every status, newest first. "
            f"The filter box searches the whole table.</div>{_search()}{extra}"
            + _table(["Status", "Kind", "Date", "Text", "Link", "Local media", "Remote id"],
                     "".join(rows)))


def _history_body(data) -> str:
    rows = []
    for h in data["history"]:
        rows.append(
            "<tr>"
            f"<td>{_esc(h.get('platform'))}</td><td class='muted'>{_esc(h.get('item_id'))}</td>"
            f"<td>{_esc(h.get('kind'))}</td><td>{_esc((h.get('text_snippet') or '')[:200])}</td>"
            f"<td class='muted'>{_fmt_dt(h.get('created_at_platform'))}</td>"
            f"<td class='muted'>{_fmt_dt(h.get('deleted_at'))}</td>"
            f"<td>{_status_badge(h.get('status'))}</td><td class='muted'>{_esc(h.get('error'))}</td></tr>")
    return (f"<h1>Deletion history</h1><div class='muted'>{len(data['history'])} row(s) — "
            f"one per deleted/edited item, newest first.</div>{_search()}"
            + _table(["Platform", "Item id", "Kind", "Snippet", "Posted", "Deleted", "Result", "Error"],
                     "".join(rows)))


def _state_badge(state) -> str:
    cls = {"done": "ok", "running": "edit"}.get((state or ""), "del")
    return f"<span class='badge {cls}'>{_esc(state or '?')}</span>"


def _jobs_body(data) -> str:
    rows = []
    for j in data["jobs"]:
        log = j.get("log") or ""
        log_html = (f"<details><summary>{len(log.splitlines())} log line(s)</summary>"
                    f"<pre>{html.escape(log)}</pre></details>") if log else ""
        rows.append(
            "<tr>"
            f"<td>{_esc(j.get('id'))}</td><td>{_esc(j.get('platform'))}</td>"
            f"<td>{_state_badge(j.get('state'))}</td>"
            f"<td class='muted'>{_esc(j.get('done'))}/{_esc(j.get('total'))} (+{_esc(j.get('errors'))} err)</td>"
            f"<td class='muted'>{_fmt_dt(j.get('started_at'))}</td>"
            f"<td class='muted'>{_fmt_dt(j.get('finished_at'))}</td>"
            f"<td><code>{_esc((j.get('filter_json') or '')[:200])}</code></td><td>{log_html}</td></tr>")
    return (f"<h1>Cleanup jobs</h1><div class='muted'>{len(data['jobs'])} job(s), newest first. "
            f"Logs are complete (capped per job by the app).</div>{_search()}"
            + _table(["Job", "Platform", "State", "Progress", "Started", "Finished", "Filter", "Log"],
                     "".join(rows)))


def _footprint_body(data) -> str:
    rows = []
    for f in data["footprint"]:
        url = f.get("url") or ""
        link = (f"<a href='{html.escape(url)}' target='_blank' rel='noopener noreferrer'>"
                f"{html.escape((f.get('title') or url)[:80])}</a>") if url else _esc(f.get("title"))
        rows.append(
            "<tr>"
            f"<td>{_esc(f.get('source'))}</td><td class='muted'>{_esc(f.get('query'))}</td>"
            f"<td>{link}</td><td>{_esc((f.get('snippet') or '')[:200])}</td>"
            f"<td>{'<span class="badge ok">present</span>' if f.get('status') == 'present' else '<span class="badge del">removed</span>'}</td>"
            f"<td class='muted'>{_fmt_dt(f.get('found_at'))}</td>"
            f"<td class='muted'>{_fmt_dt(f.get('last_seen'))}</td></tr>")
    return (f"<h1>Footprint hits</h1>"
            f"<div class='note'>The footprint table is shared across profiles until the app's "
            f"per-profile schema lands. These {len(data['footprint'])} row(s) are attributed by "
            f"exact match against this profile's identity values — what the scanner actually searches.</div>"
            f"{_search()}"
            + _table(["Source", "Query", "Where", "Snippet", "Status", "Found", "Last seen"],
                     "".join(rows)))


def _brokers_body(data) -> str:
    rows = []
    for b in data["brokers"]:
        rows.append(
            "<tr>"
            f"<td>{_esc(b.get('key'))}</td><td>{_esc(b.get('status'))}</td>"
            f"<td><code>{_esc((b.get('identity_json') or '')[:200])}</code></td>"
            f"<td class='muted'>{_fmt_dt(b.get('last_attempt'))}</td>"
            f"<td>{_esc(b.get('note'))}</td></tr>")
    return (f"<h1>Data-broker state</h1>"
            f"<div class='note warn'>GLOBAL — broker opt-out state is shared by all profiles "
            f"(machine-wide), included here for context. It is not deleted with this profile.</div>"
            f"{_search()}"
            + _table(["Broker", "Status", "Identity used", "Last attempt", "Note"], "".join(rows)))


def _credentials_body(data) -> str:
    rows = []
    for c in data["configs"]:
        plat = c["platform"]
        blob = c["data"] or ""
        if plat == IDENTITY_KEY:
            kind = "identity (rendered on the index page; HIBP key never shown)"
        elif plat.startswith("__"):
            kind = "app settings"
        else:
            kind = "platform credentials"
        fp = hashlib.sha256(blob.encode("utf-8", "replace")).hexdigest()[:12] if blob else "—"
        rows.append(f"<tr><td>{_esc(plat)}</td><td>{_esc(kind)}</td>"
                    f"<td class='muted'>{len(blob)} chars · sha256:{fp}</td>"
                    f"<td class='muted'>vault-encrypted (VLT1)</td></tr>")
    return (f"<h1>Credentials</h1>"
            f"<div class='note warn'>Credential <b>values are never rendered here — not even "
            f"masked</b>. They live in <code>credentials.json</code> as vault-encrypted blobs; "
            f"the vault key is wrapped in <code>credentials-vault-key.json</code>. Import this "
            f"export into Lethean to make them usable again.</div>"
            f"{_search()}"
            + _table(["Platform", "What it is", "Blob", "At rest"], "".join(rows)))


def _archives_body(bundles_manifest) -> str:
    rows = []
    for b in bundles_manifest:
        files_links = " · ".join(
            f"<a href='../{html.escape(rel)}'>{html.escape(Path(rel).name)}</a>" for rel in b["files"])
        media_links = "".join(
            f"<a href='../{html.escape(rel)}' target='_blank'>{html.escape(Path(rel).name)}</a><br>"
            for rel in b["media"])
        rows.append(
            "<tr>"
            f"<td>{_esc(b['platform'])}</td><td class='muted'>{_esc(b['job_id'])}</td>"
            f"<td class='muted'>{_esc(b['account'])}</td>"
            f"<td class='muted'>{_fmt_dt(b['archived_at'])}</td>"
            f"<td>{_esc(b['count'])} item(s){' · <b>encrypted</b>' if b['encrypted'] else ''}</td>"
            f"<td>{files_links}</td><td>{media_links or '<span class="muted">—</span>'}</td></tr>")
    return (f"<h1>Cleanup bundles</h1><div class='muted'>{len(bundles_manifest)} bundle(s) "
            f"attributable to this profile's jobs — original JSON/HTML copies plus every "
            f"downloaded media file.</div>{_search()}"
            + _table(["Platform", "Job", "Profile", "Archived", "Contents", "Files", "Media"],
                     "".join(rows)))
