"""Templates page (v0.4.40): editable starting-point letters the user fills in
and sends THEMSELVES. The roadmap item (owner-confirmed list, 2026-12-22):

  1. DMCA takedown notice          5. Account & data deletion request
  2. NCII takedown request         6. Data-broker opt-out request
  3. Cease & desist letter         7. Platform content-removal request
  4. GDPR/CCPA DSAR                8. Search-engine deindex request

Consent-first, same as every other outbound action in this app:
  * the app NEVER sends anything — no mail API, no form post, no automation
  * flow: pick → fill fields → live preview → copy / download → you send it
  * every document carries the same honest footer: a starting point, not legal
    advice (the cease & desist footer is deliberately heavier — it is the one
    letter a non-lawyer might mistake for a court instrument)

This module also owns the shared letter engine (TemplateKind + render_template)
so the Adults page's per-site letters and this page's general letters are filled
by the SAME pure code path — one set of honesty rules, one place to audit.
"""
import re
from dataclasses import dataclass

__all__ = ["TemplateKind", "TEMPLATES", "render_template", "clean_value"]


@dataclass(frozen=True)
class TemplateKind:
    key: str
    title: str
    when: str              # plain-English "when to use this"
    fields: tuple          # (key, label, placeholder, multiline)
    footer: str = ""       # honesty footer appended to every rendered document
    send_hint: str = ""    # where this letter usually goes (guidance, not a link)


NOT_LEGAL = "This document is a starting point, not legal advice."

TEMPLATES: dict = {
    "dmca": TemplateKind(
        key="dmca",
        title="DMCA takedown notice",
        when="Your copyrighted content (photos, video, art, writing) is posted somewhere without your permission. The strongest copyright instrument in the US — it triggers the platform's duty to act.",
        fields=(
            ("your_name", "Your full name", "Jane Q. Public", False),
            ("your_address", "Your mailing address", "Street, City, Country", False),
            ("work_description", "What the copyrighted work is", "e.g. a series of photographs I took and own the copyright to", True),
            ("infringing_urls", "URLs hosting the infringing copies (one per line)", "https://site/example/post/123", True),
            ("contact", "Email and/or phone for the response", "you@example.com", False),
            ("signature", "Your signature (typing your name counts)", "Jane Q. Public", False),
            ("extra", "Anything specific (optional)", "e.g. these URLs are mirrors of one original post", True),
        ),
        footer=(
            "I state under penalty of perjury that I am the copyright owner or authorized to act on "
            "the owner's behalf, and that the information in this notice is accurate. A knowingly "
            "false notice can carry liability under 17 U.S.C. § 512(f). " + NOT_LEGAL
        ),
        send_hint="To the site's designated DMCA agent — check their Terms or a /copyright or /dmca page for the address or form. US law requires platforms to publish one.",
    ),
    "ncii": TemplateKind(
        key="ncii",
        title="Non-consensual intimate imagery takedown",
        when="Intimate images of YOU are posted without your consent. For search-result removal, pair with StopNCII.org and the search engines' dedicated flows — they work better than letters.",
        fields=(
            ("your_name", "Your full name", "Jane Q. Public", False),
            ("platform_name", "Platform / site name", "Site name", False),
            ("infringing_urls", "URLs hosting the images (one per line)", "https://site/example/123", True),
            ("contact", "Email for the response", "you@example.com", False),
            ("extra", "Anything specific (optional)", "", True),
        ),
        footer=(
            "The images depicted are of me and were created and distributed without my consent. "
            "I request immediate removal. " + NOT_LEGAL + " "
            "For platforms that fail to act: StopNCII.org hashes your images locally and shares the "
            "hash (never the images) with participating platforms, and the FTC Take It Down route "
            "(takeitdown.ftc.gov) reports platforms that refuse after being asked."
        ),
        send_hint="To the platform's support or abuse address, and to any host in the URL list. Never reply to or visit “leak” sites beyond what a removal request requires.",
    ),
    "cease_desist": TemplateKind(
        key="cease_desist",
        title="Cease & desist letter",
        when="Harassment, unwanted contact, or misuse of your name/imagery by an identifiable person or company. A formal “stop this” demand — often the escalation step before a complaint.",
        fields=(
            ("your_name", "Your full name", "Jane Q. Public", False),
            ("recipient_name", "Recipient name", "Person or company the letter is to", False),
            ("recipient_address", "Recipient address (if known)", "Street, City — or “via email”", False),
            ("conduct_description", "What they are doing (facts only, dates where you have them)", "e.g. Since 3 December the account @x has sent me daily messages after I blocked them…", True),
            ("demanded_action", "What you want them to stop / do", "Stop contacting me and remove any images of me; confirm in writing within 14 days", True),
            ("deadline", "Response deadline", "14 days from the date of this letter", False),
            ("contact", "Email for the response", "you@example.com", False),
        ),
        footer=(
            "IMPORTANT — read before sending: this letter is a starting point, not legal advice, and "
            "it is NOT a court order; sending one does not legally obligate anyone to stop. Courts and "
            "police treat documented, factual, calm demands far better than angry ones — keep the facts, "
            "dates and requests, skip the adjectives. If the conduct is criminal (threats, stalking, "
            "image-based abuse), contact your local law enforcement FIRST or in parallel; an attorney "
            "can adapt this into a formal letter. Preserve all evidence regardless."
        ),
        send_hint="To the recipient directly (email and/or post). Keep proof of delivery — the letter matters most later, as evidence.",
    ),
    "dsar": TemplateKind(
        key="dsar",
        title="GDPR / CCPA data request (DSAR)",
        when="“Delete my data” or “give me my data” toward any company that serves you in the EU/EEA or handles California residents' data — the right covers far more companies than people expect.",
        fields=(
            ("your_name", "Your full name", "Jane Q. Public", False),
            ("your_address", "Your address (they may verify identity with it)", "Street, City, Country", False),
            ("company_name", "Company name", "Company, Inc.", False),
            ("request_kind", "What you are requesting", "Erasure of my personal data AND a copy of everything you hold (access request)", False),
            ("identity_note", "How you want to prove it is you (optional)", "e.g. the account uses this email; I can confirm from it", True),
            ("contact", "Email for the response", "you@example.com", False),
            ("extra", "Anything specific (optional)", "e.g. include marketing profiles and third parties you have shared my data with", True),
        ),
        footer=(
            "Legal basis: GDPR Articles 15–17 (access and erasure) for EU/EEA residents; the "
            "CCPA/CPRA (Cal. Civ. Code § 1798.100 et seq.) for California residents. Companies "
            "generally must respond within one month (GDPR) / 45 days (CCPA) and may only ask for "
            "identity verification proportionate to the request. " + NOT_LEGAL
        ),
        send_hint="To the company's privacy contact — privacy@domain, a DPO address, or their privacy / “Your Privacy Choices” center. Most large companies have a web form instead; the text pastes into it.",
    ),
    "account_deletion": TemplateKind(
        key="account_deletion",
        title="Account & data deletion request",
        when="Ask any company — usually via support — to delete your account and everything it holds about you, when there is no self-serve delete button.",
        fields=(
            ("your_name", "Your full name", "Jane Q. Public", False),
            ("account_handle", "Account handle / URL", "@janepublic or https://site/@janepublic", False),
            ("account_email", "Email on the account", "you@example.com", False),
            ("company_name", "Company / platform name", "Company name", False),
            ("extra", "Anything specific (optional)", "e.g. also delete payment metadata, uploads and verification documents", True),
        ),
        footer=(
            "Please confirm the deletion in writing, including any backups on their retention schedule, "
            "and name any third parties my data was shared with. " + NOT_LEGAL
        ),
        send_hint="From the email address registered on the account — it is usually the only identity check support will accept.",
    ),
    "broker_optout": TemplateKind(
        key="broker_optout",
        title="Data-broker opt-out request",
        when="For the email-only / manual brokers on the Data Brokers page that have no form or auto-flow. The Data Brokers page itself is the primary tool — this letter is the written fallback.",
        fields=(
            ("your_name", "Your full name (exactly as the profile lists you)", "Jane Q. Public", False),
            ("broker_name", "Broker name", "e.g. Whitepages / Intelius / Spokeo", False),
            ("profile_urls", "Profile URLs they list you at (one per line, if known)", "https://broker.example/people/jane-q-public", True),
            ("identifiers", "Details that pin your profile (as the broker lists them)", "e.g. age, city/state, possible relatives — whatever their page shows", True),
            ("request", "What you are requesting", "Remove my profile from your index and stop selling or sharing my data; confirm in writing", False),
            ("contact", "Email for the response", "you@example.com", False),
            ("extra", "Anything specific (optional)", "", True),
        ),
        footer=(
            "Under the CCPA/CPRA a broker must honor a deletion/opt-out request (generally within 45 "
            "days) and is then obliged to tell its data sources. Many non-California brokers honor the "
            "same request as a matter of policy. Keep the confirmation and re-check the profile after "
            "a month — opt-outs sometimes lapse. " + NOT_LEGAL
        ),
        send_hint="To the broker's opt-out/support address (usually on their Opt-out page). Run the Data Brokers page first — most catalog brokers have direct or assisted flows.",
    ),
    "content_removal": TemplateKind(
        key="content_removal",
        title="Content removal request (platform form)",
        when="Plain text for tube-site, social and platform removal forms that ask “why should this be removed” — no account needed at many sites.",
        fields=(
            ("your_name", "Your full name", "Jane Q. Public", False),
            ("content_urls", "URLs to remove (one per line)", "https://site/video/12345", True),
            ("your_relation", "Your relation to the content", "I am the person shown in / the creator of this content", False),
            ("reason", "Reason in one line", "It depicts me without my consent / I created it and did not authorize this upload", False),
            ("extra", "Anything specific (optional)", "", True),
        ),
        footer=(
            "Submit through the platform's own removal form and keep every URL listed. If the content "
            "is non-consensual imagery of you, the platform's dedicated NCII route and StopNCII.org "
            "are stronger than a general form. " + NOT_LEGAL
        ),
        send_hint="Into the platform's removal/abuse form — the Adults page catalog lists the exact form for each of its sites.",
    ),
    "deindex": TemplateKind(
        key="deindex",
        title="Search-engine deindex request",
        when="Ask a search engine to drop URLs from ITS index. Honest expectation: engines remove results mainly when the SOURCE page goes down — this letter is for the exceptions (sensitive personal data, court-ordered removal, your own old content).",
        fields=(
            ("your_name", "Your full name", "Jane Q. Public", False),
            ("engine_name", "Search engine", "e.g. Google / Bing / DuckDuckGo (via Bing)", False),
            ("urls", "URLs in their index (one per line)", "https://site/old-page", True),
            ("reason", "Why deindexing is warranted", "The page contains my private personal data / it is court-ordered removed / the source is gone but the result persists", True),
            ("contact", "Email for the response", "you@example.com", False),
            ("extra", "Anything specific (optional)", "", True),
        ),
        footer=(
            "Honest note: search engines index what they find — the durable fix is removing the source "
            "page (use the content-removal or DMCA letters), then requesting deindexing of the stale "
            "result. Google's removal tools handle specific sensitive-data cases by form, not letter; "
            "Bing results also respond to an IndexNow ping from the source owner. " + NOT_LEGAL
        ),
        send_hint="To the engine's support/removal page for the specific case (sensitive info, legal removal). For your own domains, IndexNow is the fast path — the Search Engines page automates it.",
    ),
}

_FIELD_RE = re.compile(r"[\x00-\x1f\x7f]+")


def clean_value(v: str, limit: int = 4000) -> str:
    """Strip control characters (a letter is text, not a control channel), cap length."""
    v = _FIELD_RE.sub(" ", str(v or ""))
    return v.strip()[:limit]


def render_template(kind_key: str, fields: dict, site_name: str = "", catalog: dict | None = None) -> dict:
    """Fill a template. PURE — returns {'title','text'} or raises ValueError.
    The UI renders one input per descriptor; nothing here sends anything.
    `catalog` lets a caller (adults.py) fill from its OWN kinds dict — the
    honesty rules live here once, the letter text stays where it belongs."""
    kind = (TEMPLATES if catalog is None else catalog).get(kind_key)
    if not kind:
        raise ValueError(f"unknown template kind {kind_key!r}")
    vals = {k: clean_value((fields or {}).get(k, "")) for k, _l, _p, _m in kind.fields}
    missing = [lbl for (k, lbl, _p, _m) in kind.fields
               if not vals.get(k) and k not in ("extra", "identity_note")]
    if missing:
        raise ValueError("missing required field(s): " + ", ".join(missing))
    body = "\n".join(f"{lbl}: {vals[k]}" for (k, lbl, _p, _m) in kind.fields if vals.get(k))
    header = f"To: {site_name}" if site_name else ""
    parts = [p for p in (header, kind.title, "", body) if p is not None]
    text = "\n".join(parts)
    if kind.footer:
        text += "\n\n---\n" + kind.footer
    return {"title": kind.title, "text": text}
