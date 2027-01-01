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


def _qt_string_val(data: bytes, key: bytes, limit: int = 200) -> str:
    """QuickTime/MP4 meta-atom key/value: the value follows the key name as a
    length-prefixed or null-terminated string (iPhone videos use the former
    style inside 'meta'/'udta' atoms). Best-effort, never raises."""
    i = data.find(key)
    if i == -1:
        return ""
    j = i + len(key)
    chunk = data[j:j + limit]
    # Skip a leading 1-byte size/flags region, then take printable ASCII.
    m = re.search(rb"[\x20-\x7e]{4,}", chunk)
    return m.group(0).decode("ascii", "replace") if m else ""


def extract_video_metadata(path: str) -> dict:
    """Extract EXIF/GPS metadata from a video file (round 55 batch 2 item 10).

    Camera phones embed GPS coordinates + device model + creation time in video
    metadata. This surfaces that exposure: if you archive a video from the
    archive bundles, the GPS coords are still in the file.

    Primary path is `exiftool` when installed (handles every format). Without
    it, a dependency-free fallback parses the common atoms:
      * MP4/MOV `mvhd` creation time (version 0 and 1)
      * Apple QuickTime `com.apple.quicktime.location.ISO6709` GPS string
      * Apple QuickTime `com.apple.quicktime.model` device model
      * EXIF-style GPSLatitude/GPSLongitude rationals (JPEG-EXIF payloads)

    Returns {gps_lat, gps_lon, device, timestamp, ...} — empty dict when
    nothing was found. Never raises: metadata extraction is best-effort.
    """
    p = Path(path)
    if not p.exists() or not p.is_file():
        return {}

    # --- primary: exiftool (most reliable, handles all formats) --------------
    try:
        import subprocess
        r = subprocess.run(["exiftool", "-json", str(p)],
                           capture_output=True, text=True, timeout=10)
        if r.returncode == 0:
            import json as _json
            data = _json.loads(r.stdout)
            if isinstance(data, list) and data:
                d = data[0]
                out: dict = {}
                if d.get("GPSLatitude") is not None and d.get("GPSLongitude") is not None:
                    out["gps_lat"] = d["GPSLatitude"]
                    out["gps_lon"] = d["GPSLongitude"]
                make, model = (d.get("Make") or "").strip(), (d.get("Model") or "").strip()
                if make or model:
                    out["device"] = f"{make} {model}".strip()
                if d.get("CreateDate"):
                    out["timestamp"] = str(d["CreateDate"])
                if out:
                    return out
    except Exception:  # noqa: BLE001 — no exiftool / timeout / bad JSON: fall through
        pass

    # --- fallback: dependency-free atom parsing (first 4 MB holds the moov) ---
    try:
        import struct
        from datetime import datetime, timedelta, timezone
        with open(p, "rb") as f:
            data = f.read(4_000_000)
        out = {}

        # mvhd creation time: [size:4]['mvhd':4][version:1][flags:3][creation:4|8]
        idx = data.find(b"mvhd")
        if idx != -1 and idx + 16 < len(data):
            atom = idx - 4  # start at the size field
            version = data[atom + 8]
            # creation_time sits at atom+12 either way: 4 bytes (v0) or 8 (v1).
            if version == 1 and atom + 20 <= len(data):
                ct = struct.unpack(">Q", data[atom + 12:atom + 20])[0]
            elif atom + 16 <= len(data):
                ct = struct.unpack(">I", data[atom + 12:atom + 16])[0]
            else:
                ct = 0
            # MP4 epoch is 1904-01-01; sanity-bound it (0 or absurd = skip).
            if 0 < ct < 4_000_000_000:
                dt = datetime(1904, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=ct)
                if 2000 <= dt.year <= 2100:
                    out["timestamp"] = dt.isoformat(timespec="seconds")

        # Apple QuickTime GPS: com.apple.quicktime.location.ISO6709 -> "+lat+lon/"
        iso = _qt_string_val(data, b"com.apple.quicktime.location.ISO6709")
        m = re.search(r"([+-]\d+\.\d+)([+-]\d+\.\d+)", iso)
        if m:
            out["gps_lat"] = float(m.group(1))
            out["gps_lon"] = float(m.group(2))

        # Apple QuickTime device model: com.apple.quicktime.model -> "iPhone 15 Pro"
        model = _qt_string_val(data, b"com.apple.quicktime.model")
        if model:
            out["device"] = model

        # EXIF-style GPS rationals (some tools embed JPEG-EXIF in MP4 udta)
        if "gps_lat" not in out:
            gi = data.find(b"GPSLatitude")
            gj = data.find(b"GPSLongitude")
            if gi != -1 and gj != -1:
                # Heuristic: three big-endian u32 rationals (deg/min/sec) follow
                # each key within a short window.
                def _triples(off: int):
                    vals = struct.unpack(">12I", data[off:off + 48]) if off + 48 <= len(data) else ()
                    if len(vals) >= 12 and all(v < 10**7 for v in vals[:3]):
                        d, mi, s = vals[0] / 65536, vals[1] / 65536, vals[2] / 65536
                        return d + mi / 60 + s / 3600
                    return None
                lat = _triples(gi + 12)
                lon = _triples(gj + 12)
                if lat is not None and lon is not None and -90 <= lat <= 90 and -180 <= lon <= 180:
                    out["gps_lat"] = round(lat, 6)
                    out["gps_lon"] = round(lon, 6)

        return out
    except Exception:  # noqa: BLE001 — corrupt/unreadable file: report nothing
        return {}


VIDEO_EXTS = {".mp4", ".mov", ".m4v", ".avi", ".mkv", ".webm", ".3gp"}


def scan_bundle_videos(archive_dir: str, platform: str, base: str,
                       cap: int = 25) -> list[dict]:
    """Extract metadata from every video file belonging to one archive bundle
    (media files are prefixed with the bundle base name). Capped so a bundle
    with 500 clips can't make the endpoint crawl. Never raises."""
    root = Path(archive_dir) / platform / "media"
    out: list[dict] = []
    if not root.is_dir():
        return out
    try:
        for p in sorted(root.iterdir()):
            if len(out) >= cap:
                break
            if not p.is_file() or p.suffix.lower() not in VIDEO_EXTS:
                continue
            if base and not p.name.startswith(base):
                continue
            meta = extract_video_metadata(str(p))
            meta["file"] = p.name
            out.append(meta)
    except Exception:  # noqa: BLE001 — listing failures degrade to "nothing found"
        pass
    return out
