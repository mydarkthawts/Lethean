"""Printables (Prusa account) connector — web-flow.

Vetted facts (2026-12-24): account deletion is self-service at
https://account.prusa3d.com/profile-edit/ while logged in, with the delete
option at the bottom of the page (Prusa community manager, Jan 2026). An
unauthenticated visit redirects to /login/ (probed headless). No public API
exists, so the flow drives the site's own UI with the pasted session cookies.
"""
from __future__ import annotations

from .. import webflow as wf
from ..webflow import WebFlowConnector

PROFILE_EDIT = "/profile-edit/"


class PrintablesConnector(WebFlowConnector):
    name = "printables"
    display_name = "Printables (Prusa)"
    site = "https://account.prusa3d.com"

    def account_url(self) -> str:
        return self.site + PROFILE_EDIT

    def _logged_in(self, r) -> bool:
        return r.status_code == 200 and "/login/" not in str(r.url)

    def who(self, r) -> str:
        return "Prusa account"

    def flow_steps(self, item=None):
        return [
            ("open profile-edit", wf.goto(self.account_url())),
            ("scroll to bottom", wf.scroll_bottom()),
            ("click delete control", wf.click(r"delete (my )?account|delete")),
            ("confirm", wf.click(r"confirm|yes.{0,12}delete|delete")),
            ("verify success state", wf.wait_text(r"delet|removed|logged out")),
        ]
