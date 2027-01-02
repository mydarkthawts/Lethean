"""Filters: keywords, date range and content type.

All fields are optional — an empty filter matches everything.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone


@dataclass
class Filter:
    """What the user wants to find and delete."""

    keywords: list[str] = field(default_factory=list)  # OR-match, case-insensitive substring
    since: str | None = None      # ISO date/datetime, inclusive ("2024-01-01")
    until: str | None = None      # ISO date/datetime, inclusive ("2024-06-30")
    types: set[str] = field(default_factory=set)  # e.g. {"post", "comment"}; empty = all
    max_items: int | None = None  # safety cap on how many items a job may touch

    def __post_init__(self):
        self.keywords = [k.strip() for k in (self.keywords or []) if k and k.strip()]
        self.types = {t for t in (self.types or []) if t}
        if self.max_items is not None and int(self.max_items) <= 0:
            self.max_items = None
        elif self.max_items is not None:
            self.max_items = int(self.max_items)

    @classmethod
    def from_dict(cls, d: dict) -> "Filter":
        return cls(
            keywords=list(d.get("keywords") or []),
            since=(d.get("since") or None),
            until=(d.get("until") or None),
            types=set(d.get("types") or []),
            max_items=d.get("max_items") or None,
        )

    # -- date parsing ------------------------------------------------------
    @staticmethod
    def _parse(s: str | None) -> datetime | None:
        if not s:
            return None
        s = s.strip()
        for fmt in ("%Y-%m-%dT%H:%M", "%Y-%m-%d %H:%M", "%Y-%m-%d"):
            try:
                return datetime.strptime(s, fmt).replace(tzinfo=timezone.utc)
            except ValueError:
                pass
        try:
            dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt
        except ValueError:
            raise ValueError(f"Unrecognized date format: {s!r} (use YYYY-MM-DD)")

    def since_dt(self) -> datetime | None:
        return self._parse(self.since)

    def until_dt(self) -> datetime | None:
        d = self._parse(self.until)
        if d is not None and self.until and len(self.until.strip()) == 10:
            # A bare date means "through end of that day".
            d = d.replace(hour=23, minute=59, second=59)
        return d

    @staticmethod
    def _aware(ts: datetime | None) -> datetime | None:
        if ts is None:
            return None
        return ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)

    # -- matching -----------------------------------------------------------
    def keyword_hits(self, text: str | None) -> list[str]:
        if not self.keywords or not text:
            return []
        low = text.lower()
        return [k for k in self.keywords if k.lower() in low]

    def matches(self, item) -> bool:
        """Full filter check against a platforms.base.Item."""
        if self.types and item.kind not in self.types:
            return False
        ts = self._aware(item.created_at)
        s, u = self.since_dt(), self.until_dt()
        # Undated items pass the date window (we can't prove either bound).
        if ts is not None:
            if s and ts < s:
                return False
            if u and ts > u:
                return False
        if self.keywords and not self.keyword_hits(item.text):
            return False
        return True

    def can_stop(self, ts: datetime | None) -> bool:
        """Timelines are newest-first: once we reach `since`, older pages can't match.
        An undated item (None) never triggers a stop."""
        s = self.since_dt()
        if s is None or ts is None:
            return False
        return self._aware(ts) < s
