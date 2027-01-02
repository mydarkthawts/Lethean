"""Adults-only connectors (v0.4.38): the cleanup engine behind the gated tab.

The feasibility study (research/adult-connectors-feasibility.md) found that NO
adult platform in scope exposes a public deletion API — every one routes removal
through a settings page, a support form or email. So this module is built around
what the app is actually good at: knowing what exists where, and what to send
each site. Three honest tiers:

  * Tier 1 — exposure detection: user-initiated probes only. The server-side
    fast path (probe_server) classifies HTTP answers honestly: a blocked or
    walled answer is ALWAYS 'unknown', never 'absent' — a datacenter IP that
    gets a 403 must not become a false "you\'re clean" report. The watch-browser
    path (probe_browser, server.py) is the authoritative confirmation.
  * Tier 2 — guided removal playbooks: the SITES catalog below (same spirit as
    brokers_catalog.json — adding a site is data, not code). Deep links are
    best-effort and get re-verified in the pre-release live-IP pass; the steps
    carry the precise guidance either way.
  * Tier 3 — nothing is ever auto-submitted. Deletion requests are
    irreversible; the user always clicks the final submit themselves.

Safety rails (non-negotiable, from the study):
  * off unless the profile enables it (per-profile config, server-enforced 403)
  * only two supported goals: removing YOUR OWN accounts/content, and takedowns
    of non-consensual imagery OF YOURSELF
  * no media is ever downloaded or stored — probes read status codes and small
    body snippets for classification only, then discard
  * parasite/"leak" sites are never linked, never probed — only the legal suite
    (StopNCII, Google flows, FTC Take It Down) is offered
"""
import re
from dataclasses import dataclass, field as _dc_field
from typing import Optional

# v0.4.40: the letter engine (TemplateKind + the pure renderer) moved to
# lethean/templates.py so the Templates page and this page fill letters
# through the SAME audited code path. Re-exported here unchanged.
from .templates import TemplateKind
from .templates import render_template as _render_engine
from .templates import clean_value as _clean_value


def render_template(kind_key: str, fields: dict, site_name: str = "") -> dict:
    """This module's per-site letters, filled by the shared audited engine."""
    return _render_engine(kind_key, fields, site_name, TEMPLATE_KINDS)

__all__ = ["SITES", "site_by_key", "TEMPLATE_KINDS", "render_template",
           "classify_probe", "NCII", "WALL_RE", "watch_url_for",
           "autofill_adults_page"]

# --------------------------------------------------------------------------- sites
@dataclass(frozen=True)
class Site:
    key: str
    name: str
    kind: str                 # creator | clip-store | social | tube | mainstream
    blurb: str                # honest one-liner: what this site is
    probe_url: str = ""       # https://site/{handle} template — "" = no auto-probe (honest: we are not sure of the URL pattern)
    deep_links: dict = _dc_field(default_factory=dict)   # label -> URL (best effort; live-IP pass verifies)
    steps: tuple = ()         # removal playbook, precise and honest
    templates: tuple = ()     # supported template kinds
    connector: str = ""       # existing connector to surface (the tab links, it does not rebuild)
    family_note: str = ""     # e.g. the Aylo family shares one removal form


def watch_url_for(site: Site) -> str:
    """Tier-3 (roadmap #1): the removal/settings page the watch window opens.
    Best-effort by design — the site's first deep link, the same honesty as
    the ↗ links on the catalog card; '' when the catalog carries none."""
    for u in (site.deep_links or {}).values():
        # http(s) only: a mailto: deep link is an email route, not a page to watch
        if u and u.startswith(("http://", "https://")):
            return u
    return ""


_ADULTS_FILL_JS = """
            (o) => {
              const id = o.id || {};
              const forms = Array.from(document.querySelectorAll('form'));
              if (!forms.length) return {found: false, reason: 'no <form> on page'};
              const score = f => {
                let s = 0;
                for (const i of f.querySelectorAll('input, select, textarea')) {
                  s += 1;
                  const n = ((i.name || '') + ' ' + (i.type || '')).toLowerCase();
                  if (n.includes('email') || n.includes('phone') || n.includes('name')) s += 3;
                }
                return s;
              };
              const form = forms.sort((a, b) => score(b) - score(a))[0];
              const filled = {};
              const set = (pred, val) => {
                if (!val) return false;
                for (const i of form.querySelectorAll('input, select, textarea')) {
                  if (i.type === 'hidden' || !i.name) continue;
                  const n = i.name.toLowerCase();
                  if (pred(n, i.type)) { i.value = val; i.dispatchEvent(new Event('input', {bubbles:true})); return true; }
                }
                return false;
              };
              filled.email = set((n, t) => t === 'email' || n.includes('email'), id.email);
              filled.name = set((n, t) => (n.includes('first') || n.includes('name')) && t !== 'hidden', id.name);
              if (o.letter) {
                for (const i of form.querySelectorAll('textarea, input, [contenteditable]')) {
                  const n = ((i.name || '') + ' ' + (i.id || '') + ' ' + (i.type || '')).toLowerCase();
                  if (n.includes('message') || n.includes('comment') || n.includes('note') ||
                      n.includes('reason') || n.includes('description') || n.includes('body') ||
                      n.includes('letter') || i.tagName === 'TEXTAREA') {
                    i.value = o.letter;
                    i.dispatchEvent(new Event('input', {bubbles:true}));
                    filled.letter = true;
                    break;
                  }
                }
              }
              return {found: true, inputs: form.querySelectorAll('input, select, textarea').length, filled};
            }
            """


def autofill_adults_page(page, identity: dict, letter: str = "") -> dict:
    """Roadmap #1 tier-3: pre-fill a removal/settings form in the open watch
    window — identity fields plus, when the page offers a free-text box, the
    letter body from the shared audited engine. NEVER submits and never
    touches a captcha: the irreversible final click stays a human. Returns
    the fill report ({found, inputs, filled} or {found: False, reason}).
    """
    try:
        return page.evaluate(_ADULTS_FILL_JS, {"id": identity or {}, "letter": letter or ""})
    except Exception as e:  # noqa: BLE001 — a fill failure must not kill the window
        return {"found": False, "reason": f"autofill error: {e}"}

SITES: tuple = (
    Site(
        key="onlyfans", name="OnlyFans", kind="creator",
        blurb="Creator/fan subscription platform. Account deletion is browser-only and irreversible after the phase window.",
        probe_url="https://onlyfans.com/{handle}",
        deep_links={"Account settings (deletion lives here)": "https://onlyfans.com/settings/account"},
        steps=(
            "Cancel any ACTIVE creator subscriptions first — the account cannot be deleted while one is active.",
            "Log in, open Settings → Account, choose Delete Account. Deletion is phased over roughly 30 days.",
            "After the phase window the deletion is IRREVERSIBLE — there is no re-activation. Decide deliberately.",
            "Content OTHERS posted using your imagery: use the report flow and the DMCA/NCII templates below — your account deletion does not remove their copies.",
        ),
        templates=("account_deletion", "content_takedown_dmca", "ncii_takedown", "content_removal"),
    ),
    Site(
        key="fansly", name="Fansly", kind="creator",
        blurb="Creator subscription platform. Account and KYC-data deletion are support-mediated (email-code flow).",
        deep_links={"Help center / contact": "https://fansly.com/support"},
        steps=(
            "Request account deletion through support — the flow verifies it is really you via a code to your account email.",
            "Explicitly ask for deletion of KYC / age-verification data in the same request (support confirms this is possible on request).",
            "Use the account-deletion template; the KYC-data template adds the verification-data specifics.",
        ),
        templates=("account_deletion", "ky_data_deletion", "content_takedown_dmca"),
    ),
    Site(
        key="manyvids", name="ManyVids", kind="clip-store",
        blurb="Clip store / creator marketplace. Members self-deactivate; creators delete via support email.",
        probe_url="https://www.manyvids.com/Store/{handle}/",
        deep_links={"Creator support": "mailto:help@manyvids.com"},
        steps=(
            "MEMBER account: deactivate yourself from your account settings.",
            "CREATOR account: email help@manyvids.com from your registered address with your store name and deletion request.",
            "Your own posted clips: the DMCA template covers takedown of copies elsewhere.",
        ),
        templates=("account_deletion", "content_takedown_dmca"),
    ),
    Site(
        key="clips4sale", name="Clips4Sale", kind="clip-store",
        blurb="Clip store (with iWantClips). Studio accounts are removed via account settings or support.",
        deep_links={"Site / help": "https://www.clips4sale.com/"},
        steps=(
            "Log in and use the account settings area to request deletion, or contact support from your registered email.",
            "Ask explicitly for removal of your studio page AND any stored payment/identity data.",
        ),
        templates=("account_deletion", "content_takedown_dmca", "ky_data_deletion"),
    ),
    Site(
        key="fetlife", name="FetLife", kind="social",
        blurb="Social network for the kink community. The simplest deletion path of the social ones: settings, 7-day grace period.",
        probe_url="https://fetlife.com/users/{handle}",
        deep_links={"Account settings": "https://fetlife.com/settings"},
        steps=(
            "Settings → delete profile. There is a 7-day grace period, after which the deletion completes.",
            "Export anything you want to keep BEFORE deleting — the grace period is the only way back.",
        ),
        templates=("account_deletion",),
    ),
    Site(
        key="pornhub", name="Pornhub (Aylo family)", kind="tube",
        blurb="Tube site. One public Content Removal Request form covers the whole Aylo family — no account needed.",
        family_note="The same removal form covers RedTube, YouPorn, Brazzers, EvilAngel, TitsIntern and the rest of the Aylo family — list every URL you found, one form covers them all.",
        deep_links={"Content Removal Request form": "https://www.pornhub.com/content_removal"},
        steps=(
            "Collect every URL where your content (or you, without consent) appears — the form takes a list.",
            "Use the public Content Removal Request form: own content, or the dedicated non-consensual route if you appear in content you do not own.",
            "For willful copyright infringement by a specific account, the DMCA template is the stronger instrument.",
            "If a platform fails to remove NCII after being asked: the FTC Take It Down route (NCII suite below).",
        ),
        templates=("content_removal", "content_takedown_dmca", "ncii_takedown"),
    ),
    Site(
        key="xvideos", name="XVideos", kind="tube",
        blurb="Tube site. Account deletion via account settings; content removal via the site\'s request form.",
        deep_links={"Site / help": "https://www.xvideos.com/"},
        steps=(
            "Log in and delete the account from the account settings area.",
            "Content removal: use the site\'s contact/removal request with the exact URLs.",
        ),
        templates=("account_deletion", "content_removal", "content_takedown_dmca"),
    ),
    Site(
        key="reddit", name="Reddit (NSFW subreddits)", kind="mainstream",
        blurb="Mainstream platform — already covered by Lethean\'s Reddit connector. The tab surfaces it, it does not rebuild it.",
        probe_url="https://www.reddit.com/user/{handle}",
        connector="reddit",
        deep_links={"Account settings": "https://www.reddit.com/settings/account"},
        steps=(
            "Own posts: the Accounts → Reddit connector deletes them with your logged-in session (scan → review → clean).",
            "NSFW subreddit content you did not post: report to the moderators, or use DMCA if it is your copyrighted content.",
            "Account deletion itself: reddit.com/settings/account → delete (irreversible).",
        ),
        templates=("account_deletion", "content_takedown_dmca"),
    ),
    Site(
        key="tumblr", name="Tumblr", kind="mainstream",
        blurb="Mainstream platform with adult content — covered by Lethean\'s Tumblr connector for your own posts.",
        connector="tumblr",
        deep_links={"Account settings": "https://www.tumblr.com/settings/account"},
        steps=(
            "Own posts/blogs: the Accounts → Tumblr connector handles deletion of your own content.",
            "Blog deletion: account settings → delete blog/account.",
            "Someone else\'s blog hosting your content: the report flow, or DMCA for your copyrighted work.",
        ),
        templates=("account_deletion", "content_takedown_dmca"),
    ),
    Site(
        key="x", name="X / Twitter", kind="mainstream",
        blurb="Mainstream platform — covered by Lethean\'s X connector (cookie login) for your own content.",
        probe_url="https://x.com/{handle}",
        connector="x",
        deep_links={"Account settings": "https://x.com/settings/account"},
        steps=(
            "Own media: the Accounts → X connector deletes your posts/media with your session.",
            "Media marked 'adult' stays behind the login wall — check while logged in, not from a logged-out probe.",
            "Deactivation: x.com/settings/account (deactivation is immediate-ish; deactivation ≠ instant purge — verify afterwards).",
        ),
        templates=("account_deletion", "content_takedown_dmca", "ncii_takedown"),
    ),
    # v0.6.9 growth (owner-approved 2026-12-24): the four entries the 2026-12-22 feasibility
    # study already vetted but never shipped. Surface cards link to the existing connectors;
    # the XNXX card mirrors the XVideos card's honest form-only path. No new auto-submits.
    Site(
        key="imgur", name="Imgur", kind="mainstream",
        blurb="Mainstream image host with adult content — covered by Lethean's Imgur connector for your own uploads.",
        probe_url="https://imgur.com/user/{handle}",
        connector="imgur",
        deep_links={"Site / help": "https://imgur.com/"},
        steps=(
            "Own uploads: the Accounts → Imgur connector deletes them with your logged-in session (scan → review → clean).",
            "Account deletion and anything the connector can't reach: the account settings area, or Imgur support from your registered email.",
            "Someone else's album hosting your images: the report flow, or DMCA for your copyrighted work.",
        ),
        templates=("account_deletion", "content_takedown_dmca"),
    ),
    Site(
        key="flickr", name="Flickr", kind="mainstream",
        blurb="Mainstream photo host with adult content — covered by Lethean's Flickr connector for your own photos.",
        probe_url="https://www.flickr.com/people/{handle}",
        connector="flickr",
        deep_links={"Site / help": "https://www.flickr.com/"},
        steps=(
            "Own photos: the Accounts → Flickr connector deletes them with your session (scan → review → clean).",
            "Account deletion: the account settings area offers self-deletion — export keeps BEFORE deleting.",
            "Someone else's pool or album hosting your photos: the report flow, or DMCA for your copyrighted work.",
        ),
        templates=("account_deletion", "content_takedown_dmca"),
    ),
    Site(
        key="deviantart", name="DeviantArt", kind="mainstream",
        blurb="Mainstream art platform with adult content — covered by Lethean's DeviantArt connector for your own deviations.",
        probe_url="https://www.deviantart.com/{handle}",
        connector="deviantart",
        deep_links={"Site / help": "https://www.deviantart.com/"},
        steps=(
            "Own deviations: the Accounts → DeviantArt connector deletes them with your session (scan → review → clean).",
            "Account deletion: the settings area; content removal follows the same DMCA/report paths as own content.",
            "Someone else's gallery hosting your work: the report flow, or DMCA for your copyrighted work.",
        ),
        templates=("account_deletion", "content_takedown_dmca"),
    ),
    Site(
        key="xnxx", name="XNXX", kind="tube",
        blurb="Tube site. Account deletion via account settings; content removal via the site's request form (same honest form-only path as XVideos).",
        deep_links={"Site / help": "https://www.xnxx.com/"},
        steps=(
            "Log in and delete the account from the account settings area.",
            "Content removal: use the site's contact/removal request with the exact URLs.",
            "For willful copyright infringement by a specific account, the DMCA template is the stronger instrument.",
        ),
        templates=("account_deletion", "content_removal", "content_takedown_dmca"),
    ),
    Site(
        key="playvids", name="PlayVids", kind="tube",
        blurb="Tube site. Owner-added 2026-12-24; removal path verified the same day by the wave-2 pass (copyright page, designated agent, contact page).",
        deep_links={"Copyright / DMCA": "https://www.playvids.com/copyright",
                    "Contact us": "https://www.playvids.com/contact-us"},
        steps=(
            "Your own copyrighted content on the site: email the designated agent named on their copyright page (legal@playvids.com) — that page lists the six elements a valid 17 USC 512(c)(3) notice needs, and the DMCA template here drafts them.",
            "Account questions and deletion: the contact-us page in the site footer.",
            "Lever worth knowing: their repeat-infringer policy bars any user with three good-faith effective complaints inside six months — a third complaint is a real consequence, not just a takedown.",
        ),
        templates=("account_deletion", "content_takedown_dmca"),
    ),
    # Wave-2 pass (2026-12-24): first cam-site card. Every URL below was read
    # off the live site footer the same day; no probe URL is wired because the
    # model-page pattern is not verified yet (honest-empty Tier 1 for this card).
    Site(
        key="chaturbate", name="Chaturbate", kind="cam",
        blurb="Live-cam platform. Footer publishes a remove-content form, a nonconsensual-content report form and an account-disable page — all linked below as verified.",
        deep_links={"DMCA / remove content": "https://support.chaturbate.com/hc/en-us/requests/new?ticket_form_id=5912786461332",
                    "Report nonconsensual / abusive content": "https://support.chaturbate.com/hc/en-us/requests/new?ticket_form_id=26373221045780",
                    "Disable account": "https://chaturbate.com/security/privacy/deactivate/",
                    "Support": "https://support.chaturbate.com/"},
        steps=(
            "Your recordings posted without consent: the remove-content form with the exact room/video URLs — the DMCA template drafts a valid notice for your own copyrighted material.",
            "Nonconsensual imagery of YOU: the dedicated nonconsensual/abusive-content form is the faster and stronger instrument; the StopNCII legal suite on this page also applies.",
            "Your own account: the disable page closes it; support handles data-deletion questions beyond that.",
        ),
        templates=("account_deletion", "content_takedown_dmca", "ncii_takedown"),
    ),
    Site(
        key="stripchat", name="Stripchat", kind="cam",
        blurb="Live-cam platform. Publishes a DMCA notice/takedown policy, a content-takedown support article and a support hub — verified by direct fetch.",
        deep_links={"DMCA / notice & takedown": "https://stripchat.com/dmca",
                    "DMCA content-takedown service": "https://support.stripchat.com/hc/en-us/articles/15413653350417-DMCA-content-takedown-service",
                    "Support & FAQ": "https://support.stripchat.com/hc/en-us",
                    "Privacy policy": "https://stripchat.com/privacy"},
        steps=(
            "Your content posted without consent: the DMCA page is the notice & takedown policy; the content-takedown support article is the request route. The designated copyright agent is notice@dmcanow.io (quoted, not linked).",
            "Nonconsensual imagery of YOU: the same takedown route applies; the StopNCII legal suite on this page also reaches Stripchat as a hosting platform.",
            "Your own account: use the support hub for account and data-deletion requests.",
        ),
        templates=("account_deletion", "content_takedown_dmca", "ncii_takedown"),
    ),
    Site(
        key="bongacams", name="BongaCams", kind="cam",
        blurb="Live-cam platform. Publishes a DMCA notice form (Copyright and Intellectual Property Policy), a complaints form and a privacy policy with a data-deletion contact — verified by direct fetch.",
        deep_links={"DMCA / content removal form": "https://bongacams.com/dmca",
                    "Complaints & content removal": "https://bongacams.com/complaints",
                    "Privacy policy (data deletion)": "https://bongacams.com/privacy",
                    "Terms": "https://bongacams.com/terms"},
        steps=(
            "Your content posted without consent: the DMCA page carries the notice form (content links + your email + description); the Cloudflare check and final submit stay with you.",
            "Nonconsensual imagery of YOU: the same DMCA form is the takedown route; the StopNCII legal suite on this page also applies.",
            "Your own account / data: the privacy policy lists the data-deletion contact (dpo@bongacams.com) and data-subject rights; the complaints form handles removal complaints.",
            "Note: the DMCA form is age-gated — on a Texas/age-walled network you may need to verify your age on the site first before the form renders.",
        ),
        templates=("account_deletion", "content_takedown_dmca", "ncii_takedown"),
    ),
)

SITE_KEYS = tuple(s.key for s in SITES)


def site_by_key(key: str) -> Optional[Site]:
    for s in SITES:
        if s.key == key:
            return s
    return None


# --------------------------------------------------------------------------- templates
# Every template is a STARTING POINT the user fills in and sends themselves.
# The app never sends anything. Fields are rendered as a form by the UI.
# (TemplateKind itself now lives in templates.py — see the import above.)
TEMPLATE_KINDS: dict = {
    "account_deletion": TemplateKind(
        key="account_deletion",
        title="Account & data deletion request",
        when="Ask a platform (usually via support) to delete your account and the data it holds about you.",
        fields=(
            ("your_name", "Your full name", "Jane Q. Public", False),
            ("account_handle", "Account handle / URL", "@janepublic or https://site/@janepublic", False),
            ("account_email", "Email on the account", "you@example.com", False),
            ("extra", "Anything specific (optional)", "e.g. also delete payment metadata and verification documents", True),
        ),
        footer="Sent by you, from your own email account. Keep a copy for your records.",
    ),
    "content_takedown_dmca": TemplateKind(
        key="content_takedown_dmca",
        title="DMCA takedown notice",
        when="Your copyrighted content (photos, video, art) is posted somewhere without your permission.",
        fields=(
            ("your_name", "Your full name", "Jane Q. Public", False),
            ("your_address", "Your address", "Street, City, Country", False),
            ("work_description", "What the copyrighted work is", "e.g. a series of photographs I took and own the copyright to", True),
            ("infringing_urls", "URLs hosting the infringing copies (one per line)", "https://site/example/post/123", True),
            ("contact_email", "Email for the response", "you@example.com", False),
        ),
        footer=(
            "I state under penalty of perjury that I am the copyright owner or authorized to act on "
            "the owner\'s behalf, and that the information in this notice is accurate. A knowingly "
            "false notice can carry liability under 17 U.S.C. § 512(f). This document is a starting "
            "point, not legal advice."
        ),
    ),
    "content_removal": TemplateKind(
        key="content_removal",
        title="Content removal request (platform form)",
        when="Tube sites and platforms with a public removal form that does NOT require an account — paste this text into the form.",
        fields=(
            ("your_name", "Your full name", "Jane Q. Public", False),
            ("content_urls", "URLs to remove (one per line)", "https://site/video/12345", True),
            ("your_relation", "Your relation to the content", "I am the person shown in / the creator of this content", False),
            ("extra", "Anything specific (optional)", "", True),
        ),
        footer="Submit through the platform\'s own removal form. If the content is non-consensual imagery of you, the NCII suite is the stronger route.",
    ),
    "ky_data_deletion": TemplateKind(
        key="ky_data_deletion",
        title="KYC / age-verification data deletion request",
        when="Ask a platform to delete the identity documents and verification data you uploaded to comply with age-verification rules.",
        fields=(
            ("your_name", "Your full name", "Jane Q. Public", False),
            ("account_handle", "Account handle / URL", "@janepublic", False),
            ("account_email", "Email on the account", "you@example.com", False),
            ("extra", "Anything specific (optional)", "e.g. confirm deletion includes ID scans and self-verification photos", True),
        ),
        footer="Verification data is often retained longer than the account itself — ask for explicit written confirmation of deletion.",
    ),
    "ncii_takedown": TemplateKind(
        key="ncii_takedown",
        title="Non-consensual intimate imagery takedown",
        when="Intimate images of YOU are posted without your consent. Pair with StopNCII.org and the Google NCII flows (NCII suite on the Adults page).",
        fields=(
            ("your_name", "Your full name", "Jane Q. Public", False),
            ("infringing_urls", "URLs hosting the images (one per line)", "https://site/example/123", True),
            ("platform_name", "Platform / site name", "Site name", False),
            ("contact_email", "Email for the response", "you@example.com", False),
        ),
        footer=(
            "The images depicted are of me and were created and distributed without my consent. "
            "I request immediate removal. This document is a starting point, not legal advice — "
            "for platforms that fail to act, the FTC Take It Down route (see the NCII suite) exists."
        ),
    ),
}

# --------------------------------------------------------------------------- probe classification
WALL_RE = re.compile(
    r"captcha|are you a robot|unusual traffic|verify (?:you are|that you.?re) human"
    r"|human verification|just a moment|checking your browser|access denied|cf-chl", re.I)

# Covers the soft-404 phrasings real sites use: "user not found", "was not/wasn't found",
# "does not / doesn't / doesnt exist", "does not have any posts", a literal 404.
NOT_FOUND_RE = re.compile(r"(?:user|page|profile|account|content) (?:was |is )?n'?(?:o|of)t found"
                          r"|doe[snt']* ?n.?t exist|doe[snt] (?:have )?any (?:posts|content)|\b404\b", re.I)


def classify_probe(status: Optional[int], body: str = "", err: str = "") -> dict:
    """Honest classification of one probe answer. PURE.

    Rules (the honesty contract from the feasibility study):
      * anything that is not a clean answer is 'unknown' — a block, a wall, a
        timeout or a 5xx is NEVER reported as 'absent'
      * 'exists' and 'likely_absent' are both fast-pass signals and both say
        'verify' — the watch-browser probe is the authoritative confirmation
    """
    if err:
        return {"verdict": "unknown", "note": f"could not reach the site ({_clean_value(err, 160)}) — blocked or offline; verify in the watch browser"}
    if status is None:
        return {"verdict": "unknown", "note": "no HTTP answer — verify in the watch browser"}
    if WALL_RE.search(body or ""):
        return {"verdict": "unknown", "note": "anti-bot wall — the site blocked the fast pass; verify in the watch browser"}
    if status == 200:
        if NOT_FOUND_RE.search(body or ""):
            return {"verdict": "likely_absent", "note": "page loaded but reports no such profile (fast pass — verify)"}
        return {"verdict": "exists", "note": "page loaded (fast pass — verify it is really the profile in the watch browser)"}
    if status in (404, 410):
        return {"verdict": "likely_absent", "note": f"HTTP {status} (fast pass — verify)"}
    return {"verdict": "unknown", "note": f"HTTP {status} — blocked or rate-limited from this server; the watch-browser probe is authoritative"}


def probe_server(site: Site, handle: str, user_agent: str = "", timeout: float = 12.0) -> dict:
    """Tier-1 server-side fast path. Fetches the profile URL, classifies, DISCARDS.
    No media, no bodies stored — only the classification comes back."""
    import httpx
    handle = _clean_value(handle, 120).lstrip("@").strip("/")
    if not handle:
        raise ValueError("handle is required")
    url = site.probe_url.format(handle=handle) if site.probe_url else ""
    if not url:
        return {"verdict": "unknown",
                "note": f"{site.name}: no auto-probe (we are not confident of the URL pattern) — use the playbook and the watch browser"}
    headers = {"User-Agent": user_agent} if user_agent else {}
    try:
        r = httpx.get(url, headers=headers, timeout=timeout, follow_redirects=True)
        body = r.text[:200_000] if r.status_code == 200 else ""
        out = classify_probe(r.status_code, body)
    except Exception as e:  # noqa: BLE001
        out = classify_probe(None, err=str(e)[:160])
    out["url"] = url
    out["via"] = "server"
    return out


# --------------------------------------------------------------------------- NCII suite
NCII = {
    "intro": ("Non-consensual intimate imagery (NCII) is the most important real-world case for "
              "this page: images posted OF YOU without consent. The tooling below is mature, "
              "free, and runs in your own browser — Lethean never uploads your images anywhere."),
    "suite": (
        {"key": "stopncii", "name": "StopNCII.org",
         "url": "https://stopncii.org/",
         "what": "Creates a cryptographic hash of your images ON YOUR MACHINE and shares the hash "
                 "(never the images) with participating platforms — including Google, which has "
                 "ingested StopNCII hashes for proactive removal since Sept 2025."},
        {"key": "google_sexual", "name": "Google — sexual content about you",
         "url": "https://support.google.com/websearch/answer/3143948",
         "what": "Google\'s dedicated removal flow for explicit content depicting you. Fill the form "
                 "with the exact URLs; removals apply to Google Search results."},
        {"key": "google_extortion", "name": "Google — extortion / blackmail sites",
         "url": "https://support.google.com/websearch/answer/9172218",
         "what": "Dedicated flow when the imagery is being used to extortion or blackmail."},
        {"key": "ftc", "name": "FTC — Take It Down Act reporting",
         "url": "https://takeitdown.ftc.gov/",
         "what": "Report platforms that FAILED to remove NCII after being asked. The Take It Down "
                 "Act obligates platforms to expeditiously remove NCII; this is the escalation route."},
        {"key": "bing", "name": "Bing content removal",
         "url": "https://www.bing.com/webmasters/content-removal",
         "what": "Bing\'s own removal-report form — complements the Google flows for other search engines."},
    ),
    "rails": ("Never link or probe parasite/\"leak\" sites — they re-host the imagery and can spread "
              "it further. The legal suite above is the only route this page offers for them."),
}
