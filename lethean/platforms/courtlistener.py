"""CourtListener connector (round 55 batch 2, item 8 — public records).

CourtListener (courtlistener.org) is a free, no-key API for US court records.
This connector searches for your name (from the identity profile) in court
records and returns hits as items — one per case found.

DETECTION-ONLY by design: court records cannot be deleted via API. Removal
requires the court's own record-sealing process (varies by jurisdiction), so
delete_item raises honestly and delete_batch returns all-False. The value here
is knowing WHERE your name appears in public court records.

The free anonymous API is rate-limited (~5 req/min), so one search per scan
with a polite pause — no pagination hammering.
"""
from __future__ import annotations

import time
from datetime import datetime, timezone

import httpx

from .. import LETHEAN_UA
from ..filters import Filter
from .base import Connector, Item

API = "https://www.courtlistener.com/api/rest/v4"
IDENTITY_KEY = "__identity"  # same key server.py uses for the identity profile


class CourtListenerConnector(Connector):
    name = "courtlistener"
    display_name = "Court records (CourtListener)"
    kinds = ["court_case"]
    login_hint = (
        "No login required — CourtListener's API is free and public. "
        "Set your full name in the identity profile (Footprint page) and scan: "
        "this connector searches US court records for that name. "
        "Detection-only — court records are removed through the court's own "
        "sealing process, not an API call."
    )
    auth_fields = []  # no auth required

    def status(self) -> dict:
        ident = self.store.get_config(IDENTITY_KEY, self.account) or {}
        name = (ident.get("name") or "").strip()
        if not name:
            # F-026(a) (owner decision 2027-01-02): honest reporting — without a
            # name this connector can do nothing, so it is NOT "authenticated".
            return {"authenticated": False, "who": "",
                    "detail": "No name in the identity profile — set it on the Footprint page to search"}
        return {"authenticated": True, "who": name,
                "detail": "Free public API — searching US court records for this name"}

    def list_items(self, f: Filter, progress=None):
        ident = self.store.get_config(IDENTITY_KEY, self.account) or {}
        name = (ident.get("name") or "").strip()
        if not name:
            return  # nothing to search for
        try:
            r = httpx.get(
                f"{API}/search/",
                params={"q": name, "type": "o", "order_by": "score desc"},
                headers={"User-Agent": LETHEAN_UA},
                timeout=20,
            )
            if r.status_code != 200:
                return
            results = (r.json() or {}).get("results") or []
            for case in results[:50]:  # cap at 50 — one search per scan, no pagination
                case_name = case.get("caseName") or case.get("case_name") or "Unknown case"
                court = case.get("court") or {}
                court_name = court.get("court_name") or "Unknown court"
                docket = case.get("docketNumber") or case.get("docket_number") or ""
                filed = case.get("filedDate") or case.get("filed_date") or ""
                path = case.get("absolute_url") or ""
                url = f"https://www.courtlistener.com{path}" if path else "https://www.courtlistener.com/"
                cid = str(case.get("id") or case.get("docket_id") or url)
                created = datetime.now(timezone.utc)
                if filed:
                    try:
                        created = datetime.fromisoformat(filed).replace(tzinfo=timezone.utc)
                    except ValueError:
                        pass
                yield Item(
                    id=cid, platform=self.name, kind="court_case",
                    text=f"{case_name} — {court_name}" + (f" (docket {docket})" if docket else ""),
                    created_at=created, url=url,
                    extra={"court": court_name, "docket": str(docket), "filed_date": str(filed)},
                )
            time.sleep(0.5)  # polite pause — the free API is rate-limited
        except Exception:  # noqa: BLE001 — one API failure never kills the scan
            pass

    def delete_batch(self, items: list[Item]) -> list[bool]:
        """Court records cannot be deleted via API — detection-only."""
        return [False] * len(items)

    def delete_item(self, item: Item) -> None:
        raise NotImplementedError(
            "Court records cannot be deleted via API. To request sealing or "
            "correction, contact the court clerk — the process varies by jurisdiction."
        )
