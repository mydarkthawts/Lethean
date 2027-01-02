"""eBay connector — your own active listings, via the browser you already trust.

Round 49 (owner direction: "there has to be a way we can scrape the page and
automate most tasks"). eBay's modern Listing API is GraphQL and needs an
approved production keyset (eBay's application growth check), so the frictionless
tier ships first: a cookie door plus browser-driven flows over eBay's own
selling pages — the same clicks a human makes, after YOUR delete decision.

  - door: log in at ebay.com in the visible window; the full cookie header is
    harvested (eBay auth is spread over several cookies, not one).
  - list: the logged-in My eBay selling page is scraped for /itm/ listing
    anchors (href patterns outlive CSS class revamps).
  - delete: per listing, the row carrying that item id is scoped, its "End
    item" control clicked, the confirmation submitted, and the ended state
    verified — or a FlowError names the step that failed. Never a silent
    success, never a retried destructive click.

Account closure is NOT automated here: eBay's privacy portal sits behind an
hCaptcha splash (vetted round 22) and stays an assisted manual playbook.
"""
from __future__ import annotations

import re

from ..webflow import FlowError, WebFlowConnector, challenge_detail, goto as _goto
from ..webflow import click as _click, wait_text as _wait_text

SELLING = "/mys/selling"

# Collect the seller's own listing anchors: href pattern over class names, so a
# UI revamp that renames s-item classes still lists correctly.
_LIST_JS = """() => {
  const out = [], seen = new Set();
  for (const a of document.querySelectorAll('a[href*="/itm/"]')) {
    const m = (a.getAttribute('href') || '').match(/\\/itm\\/(\\d+)/);
    if (!m || seen.has(m[1])) continue;
    const txt = (a.innerText || a.textContent || '').trim().replace(/\\s+/g, ' ');
    if (!txt || txt.length < 3) continue;
    seen.add(m[1]);
    out.push({id: m[1], text: txt.slice(0, 300), url: a.href.split('?')[0]});
  }
  return out;
}"""


class EbayConnector(WebFlowConnector):
    name = "ebay"
    display_name = "eBay (active listings)"
    site = "https://www.ebay.com"
    kinds = ["listing"]
    door = {"url": "https://www.ebay.com/", "mode": "cookies"}
    login_hint = (
        "Click Connect and log in as usual in the window that opens — the full "
        "cookie header is picked up automatically. Your active listings are read "
        "from the selling page and ended through eBay's own UI, one at a time, "
        "only after you press Delete on them. Account closure is not automated "
        "here: eBay's privacy portal is hCaptcha-walled and stays a manual step."
    )
    auth_fields = [("cookie", "Full cookie header (paste from DevTools)")]

    def account_url(self) -> str:
        return self.site + "/mys/home"

    def _logged_in(self, r) -> bool:
        u = str(r.url).lower()
        return r.status_code == 200 and "signin.ebay.com" not in u

    def who(self, r) -> str:
        t = r.text or ""
        for pat in (r'"username":"([^"]+)"',
                    r'Hi[!,]?\s+([A-Za-z0-9_.+-]{2,40})',
                    r'/id/([A-Za-z0-9_.+-]{2,40})'):
            m = re.search(pat, t)
            if m:
                return m.group(1)
        return "eBay account"

    # -- listing enumeration (browser scrape of the logged-in selling page) ----
    def list_flow(self) -> dict:
        return {"url": self.site + SELLING, "js": _LIST_JS}

    # -- deletion flow ----------------------------------------------------------
    def _end_row_step(self, item):
        """Scope the End control to the row carrying THIS item id. A global
        first-match click would end the wrong listing."""
        def step(page):
            if not getattr(item, "id", ""):
                raise FlowError("eBay: listing carries no item id — the End click "
                                "cannot be scoped to a row")
            link = page.locator(f'a[href*="/itm/{item.id}"]').first
            row = link.locator("xpath=ancestor::*[self::tr or self::li][1]")
            row.get_by_text(re.compile(r"end item|end listing", re.I)).first.click(
                timeout=10000)
        return step

    def flow_steps(self, item=None):
        steps = [("open selling page", _goto(self.site + SELLING))]
        if item is None:
            return steps
        steps += [
            (f"end row for {item.id or '?'}", self._end_row_step(item)),
            ("confirm end", _click(r"end item|end listing|yes, end")),
            ("verify ended", _wait_text(r"ended|no longer active|removed|cancelled|success")),
        ]
        return steps

    def delete_item(self, item) -> None:
        if not getattr(item, "id", ""):
            raise FlowError("eBay: listing carries no item id — refusing to run "
                            "an unscoped destructive flow")
        super().delete_item(item)
