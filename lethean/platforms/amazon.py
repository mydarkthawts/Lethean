"""Amazon (account closure) connector — web-flow.

Vetted facts (2026-12-24, official help node GDK92DNLSGWTV6MP, public page
rendered in a real browser): step 1 links to https://www.amazon.com/privacy/
data-deletion; an unauthenticated GET 302s to /ap/signin with return_to that
same page (probed). Logged-in page per the official steps: an optional reason
dropdown, a consent checkbox reading "Yes, I want to permanently close my
Amazon account and delete my data", then the "Close my Account" button.
Amazon then sends a confirmation by email/SMS that the owner must reply to
within five days — the irreversible step stays human by construction, and an
unconfirmed request simply expires, so submitting the request is reversible.
"""
from __future__ import annotations

from .. import webflow as wf
from ..webflow import WebFlowConnector

DATA_DELETION = "/privacy/data-deletion"


class AmazonConnector(WebFlowConnector):
    name = "amazon"
    display_name = "Amazon (account closure)"
    site = "https://www.amazon.com"

    def account_url(self) -> str:
        return self.site + DATA_DELETION

    def _logged_in(self, r) -> bool:
        # Logged-out probes bounce through the /nojavascript bot interstitial
        # with the signin URL percent-encoded inside __rx_crp, so the plain
        # "/ap/signin" substring check missed it and anonymous visitors
        # reported "authenticated" (owner audit, round 44).
        u = str(r.url).lower()
        return (r.status_code == 200 and "/ap/signin" not in u
                and "%2faf%2fsignin" not in u and "/nojavascript" not in u)

    def who(self, r) -> str:
        return "Amazon account"

    def flow_steps(self, item=None):
        return [
            ("open data-deletion", wf.goto(self.account_url())),
            ("tick consent checkbox", wf.check(r"yes, i want to permanently close")),
            ("select Close my Account", wf.click(r"close my account")),
            ("verify request state", wf.wait_text(r"confirmation|received|request|closed")),
        ]
