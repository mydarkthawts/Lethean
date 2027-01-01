"""MakerWorld (Bambu Lab account) connector — web-flow.

Vetted facts (2026-12-24): deletion runs from the account settings /
cancellation page (Bambu's own forum answer: avatar -> Profile Settings ->
Delete Account; success lands on /en/cancellation/success). Probed:
/en/cancellation sits behind a Cloudflare challenge for headless clients
(403 + cf_chl token), so the pasted cookie header must include cf_clearance
from a browser that passed it — the same honest rule the Quora connector
documents.
"""
from __future__ import annotations

from .. import webflow as wf
from ..webflow import WebFlowConnector

CANCEL = "/en/cancellation"


class MakerWorldConnector(WebFlowConnector):
    name = "makerworld"
    display_name = "MakerWorld (Bambu Lab)"
    site = "https://bambulab.com"

    def account_url(self) -> str:
        return self.site + CANCEL

    def _logged_in(self, r) -> bool:
        # Logged-out probes redirect to /en/sign-in?to=… and still return 200 —
        # a bare status-code check reported "authenticated" for anonymous
        # visitors (owner audit, round 44). The cancellation page only renders
        # at /en/cancellation when the session is real.
        return r.status_code == 200 and "/sign-in" not in str(r.url).lower()

    def who(self, r) -> str:
        return "Bambu Lab account"

    def flow_steps(self, item=None):
        return [
            ("open cancellation page", wf.goto(self.account_url())),
            ("click delete account", wf.click(r"delete account|delete")),
            ("confirm", wf.click(r"confirm|continue|yes.{0,12}delete")),
            ("verify success page", wf.wait_url(r"/cancellation/success")),
        ]
