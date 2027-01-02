"""Shared guards for untrusted HTTP responses (audit F-028 / F-028-gen).

Both live here so every untrusted fetcher — broker opt-out forms, the
search-engine scrapers, future ones — uses ONE implementation instead of
per-module copies:

- guard_encoding(): refuses responses stacking more than MAX_ENC_LAYERS
  Content-Encoding layers (the CVE-2026-142229 amplification class). Call
  inside client.stream(), BEFORE the body is read.
- read_capped(): streams a response body with a hard byte cap.
"""
from __future__ import annotations

MAX_ENC_LAYERS = 3


def guard_encoding(headers) -> None:
    """Raise if the response stacks more than MAX_ENC_LAYERS Content-Encoding
    layers (CVE-2026-142229 class). Call INSIDE client.stream(), before reading."""
    enc = (headers.get("content-encoding") or "").lower()
    layers = [p.strip() for p in enc.split(",") if p.strip() and p.strip() != "identity"]
    if len(layers) > MAX_ENC_LAYERS:
        raise RuntimeError(f"refusing response with {len(layers)} stacked Content-Encoding layers")


def read_capped(r, cap: int) -> bytes:
    """Read a streamed response body with a hard byte cap."""
    out = bytearray()
    for chunk in r.iter_bytes(65536):
        out.extend(chunk)
        if len(out) > cap:
            raise RuntimeError("response body exceeded the size cap")
    return bytes(out)
