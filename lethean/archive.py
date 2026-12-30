"""Local archive: save a copy of what you delete before it's gone.

"Keep a private copy": each cleanup job with archiving enabled gets a JSON
file (machine-readable) and an HTML file (human-readable) under the data dir
— nothing is uploaded anywhere. Two extras beyond a plain JSON dump:

  * media — image/video attachments referenced by items are downloaded into
    the bundle's `media/` folder, so you keep the actual files, not just URLs
    that will rot (streamed with a per-file size cap — E4/P5.2)
  * optional encryption — pass a passphrase and the JSON is sealed with
    AES-256-GCM (PBKDF2, 200k iterations) as <base>.json.enc
"""
from __future__ import annotations

import html
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path

MAGIC = b"SDAB1\x00"   # file signature for encrypted bundles
MAX_MEDIA_PER_BUNDLE = 60
# E4/P5.2: per-file size cap — one giant "video" URL must not OOM the process.
# Oversized files are skipped (the URL stays in the bundle JSON); a lying or
# missing Content-Length is caught while streaming, partial files unlinked.
MAX_MEDIA_FILE_BYTES = 200 * 1024 * 1024  # 200 MB/file


def _encrypt(data: bytes, passphrase: str) -> bytes:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.hazmat.primitives import hashes

    salt = os.urandom(16)
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=200_000)
    key = kdf.derive(passphrase.encode("utf-8"))
    nonce = os.urandom(12)
    return MAGIC + salt + nonce + AESGCM(key).encrypt(nonce, data, None)


def _decrypt(data: bytes, passphrase: str) -> bytes:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.hazmat.primitives import hashes

    if not data.startswith(MAGIC):
        raise ValueError("not an encrypted Lethean archive")
    salt, nonce, ct = data[len(MAGIC):len(MAGIC) + 16], data[len(MAGIC) + 16:len(MAGIC) + 28], data[len(MAGIC) + 28:]
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=200_000)
    key = kdf.derive(passphrase.encode("utf-8"))
    return AESGCM(key).decrypt(nonce, ct, None)


def sanitize_media_stem(item_id) -> str:
    """Filesystem-safe stem for an item's media files (E7 harvest/deletion
    attribute media back to bundles/items through this exact transform)."""
    return re.sub(r"[^\w.-]+", "_", str(item_id or "x"))[:60]


def _media_urls(item: dict) -> list[str]:
    ex = item.get("extra") or {}
    urls = []
    if isinstance(ex.get("media_urls"), list):
        urls += [u for u in ex["media_urls"] if isinstance(u, str) and u.startswith("http")]
    elif isinstance(ex.get("media_url"), str) and ex["media_url"].startswith("http"):
        urls.append(ex["media_url"])
    return urls


def _download_media(media_dir: Path, items: list[dict], base: str = "") -> int:
    """Fetch item attachments into media_dir. Returns files saved.

    E7/multi-identity fix: filenames are prefixed with the bundle `base`
    (`<platform>-job<id>-<stamp>-`), so two bundles — including two different
    profiles' bundles — that archived the SAME item id can never overwrite
    each other's media in the platform-wide media/ folder. Legacy bundles
    (unprefixed names) keep working; harvesters match them by item-id prefix.

    E4/P5.2 fix: responses are STREAMED and capped at MAX_MEDIA_FILE_BYTES
    (Content-Length checked up front; the running total checked while reading).
    Oversized files are skipped and any partial/empty file is unlinked — the
    old code buffered whole bodies, so one giant "video" URL could OOM.
    """
    import httpx
    from .browser import page_headers

    saved = 0
    seen: set[str] = set()
    with httpx.Client(headers=page_headers(), follow_redirects=True, timeout=20) as c:
        for it in items:
            if saved >= MAX_MEDIA_PER_BUNDLE:
                break
            for url in _media_urls(it):
                if saved >= MAX_MEDIA_PER_BUNDLE or url in seen:
                    continue
                seen.add(url)
                try:
                    with c.stream("GET", url) as r:
                        if r.status_code != 200:
                            continue
                        cl = r.headers.get("content-length")
                        if cl and cl.isdigit() and int(cl) > MAX_MEDIA_FILE_BYTES:
                            continue  # E4/P5.2: oversized — skip before downloading
                        ct = r.headers.get("content-type", "").split(";")[0].strip()
                        ext = {"image/jpeg": ".jpg", "image/png": ".png", "image/gif": ".gif",
                               "image/webp": ".webp", "video/mp4": ".mp4", "video/quicktime": ".mov",
                               "audio/mpeg": ".mp3"}.get(ct, ".bin")
                        safe = sanitize_media_stem(it.get("id", "x"))
                        stem = f"{base}-{safe}" if base else safe
                        path = media_dir / f"{stem}-{saved}{ext}"
                        total = 0
                        over = False
                        with open(path, "wb") as fh:
                            for chunk in r.iter_bytes(65536):
                                total += len(chunk)
                                if total > MAX_MEDIA_FILE_BYTES:
                                    over = True
                                    break
                                fh.write(chunk)
                        if over or not total:
                            path.unlink(missing_ok=True)  # never keep partial/empty residue
                            continue
                        saved += 1
                except httpx.HTTPError:
                    continue
    return saved


def write_archive(archive_dir: str, platform: str, job_id: int, items: list[dict],
                  passphrase: str | None = None, media: bool = True,
                  account: str = "default") -> dict:
    """Write a bundle for the given item dicts. Returns {json_path, html_path,
    enc_path?, media_count} (paths are absolute).

    `account` (E7/B3): recorded in the payload + meta sidecar so bundles can be
    attributed to a profile directly — and purged with it on full delete."""
    out = Path(archive_dir) / platform
    out.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    base = f"{platform}-job{job_id}-{stamp}"

    payload = {
        "platform": platform,
        "job_id": job_id,
        "account": account,
        "archived_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "count": len(items),
        "items": items,
    }
    raw = json.dumps(payload, indent=2, ensure_ascii=False).encode("utf-8")
    json_path = out / f"{base}.json"
    json_path.write_bytes(raw)

    enc_path = None
    if passphrase:
        enc_path = out / f"{base}.json.enc"
        enc_path.write_bytes(_encrypt(raw, passphrase))

    media_count = 0
    if media:
        media_dir = out / "media"
        media_dir.mkdir(exist_ok=True)
        media_count = _download_media(media_dir, items, base=base)

    # Small sidecar so the UI can list bundles without parsing big JSON files.
    meta = {"platform": platform, "job_id": job_id, "account": account,
            "archived_at": payload["archived_at"],
            "count": len(items), "encrypted": bool(enc_path), "media_count": media_count,
            "json": json_path.name}
    (out / f"{base}.meta.json").write_text(json.dumps(meta), encoding="utf-8")

    rows = []
    for it in items:
        created = (it.get("created_at") or "")[:19].replace("T", " ")
        rows.append(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td><a href='{}'>{}</a></td></tr>".format(
                html.escape(created),
                html.escape(it.get("kind") or ""),
                html.escape((it.get("text") or "")[:400]),
                html.escape(it.get("url") or ""),
                html.escape((it.get("url") or "")[:80]),
            )
        )
    html_path = out / f"{base}.html"
    p = html.escape(platform)
    t = payload["archived_at"]  # same timestamp as the JSON + meta sidecar
    media_note = f" {media_count} media files in <code>media/</code>." if media_count else ""
    html_path.write_text(
        f"<!doctype html><meta charset='utf-8'><title>Archive {p} job {job_id}</title>"
        f"<body style='font:14px system-ui;max-width:900px;margin:24px auto'>"
        f"<h1>{p} — cleanup job {job_id}</h1><p>{len(items)} items archived {t}.{media_note}</p>"
        f"<table border='1' cellspacing='0' cellpadding='6'>{''.join(rows)}</table>",
        encoding="utf-8",
    )
    return {"json_path": json_path, "html_path": html_path,
            "enc_path": enc_path, "media_count": media_count}


def list_bundles(archive_dir: str) -> list[dict]:
    """Read every *.meta.json under the archive dir, newest first."""
    root = Path(archive_dir)
    out = []
    if not root.exists():
        return out
    for meta_file in sorted(root.glob("*/*.meta.json"), reverse=True):
        try:
            m = json.loads(meta_file.read_text(encoding="utf-8"))
        except (ValueError, OSError):
            continue
        d = meta_file.parent
        m["files"] = {
            "json": (d / m.get("json", "")).exists() if m.get("json") else False,
            "html": (d / meta_file.name.replace(".meta.json", ".html")).exists(),
            "enc": (d / meta_file.name.replace(".meta.json", ".json.enc")).exists(),
        }
        out.append(m)
    return out


def bundle_path(archive_dir: str, platform: str, filename: str) -> Path:
    """Resolve a file inside the archive dir with traversal protection."""
    root = Path(archive_dir).resolve()
    p = (root / platform / filename).resolve()
    # is_relative_to, not startswith: "/data/archive-evil" would pass a
    # string-prefix check against "/data/archive".
    if not p.is_relative_to(root) or not p.is_file():
        raise ValueError("no such archive file")
    return p
