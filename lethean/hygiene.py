"""Data hygiene — the four-step identity workflow.

Implements the same sequence as IntelTechniques' free guides (requests →
freeze → remove → exposure cleanup), adapted to run locally:

  * credit   — freezes / fraud alerts / prescreen opt-out at the major and
               minor credit bureaus (deep links + phone + mail, status tracked)
  * screening— consumer reporting agencies used for employment/rental/
               insurance screening; request a copy of your file from each
  * exposure — credential-exposure lookup services (HIBP, DeHashed, …);
               search your email and remove it, per-service mailto with the
               exact wording the service expects
  * archives — web-archive takedowns for domains you own: live archive.org
               capture scan (CDX API), generated robots.txt / verify.txt /
               noarchive snippets and pre-filled DMCA emails
"""
from __future__ import annotations

import urllib.parse

import httpx

from .browser import page_headers

# --------------------------------------------------------------------------- credit freezes & alerts
# Each entry is merged into the broker catalog (category 'credit') so the
# existing status tracking / mark-submitted UI works unchanged.
CREDIT = [
    dict(key="freeze_equifax", name="Equifax — credit freeze",
         domain="equifax.com", url="https://www.equifax.com/personal/credit-report-services/credit-freeze/",
         hint="Phone 800-685-1111 · Mail: Equifax Security Freeze, PO Box 105788, Atlanta GA 30348-5788. Online first; phone/mail if declined (common)."),
    dict(key="freeze_experian", name="Experian — credit freeze",
         domain="experian.com", url="https://www.experian.com/freeze/center.html",
         hint="Phone 888-397-3742 · Mail: Experian Security Freeze, PO Box 9554, Allen TX 75013."),
    dict(key="freeze_transunion", name="TransUnion — credit freeze",
         domain="transunion.com", url="https://service.transunion.com/dss/orderStep1_form.page",
         hint="Phone 888-909-8872 · Mail: TransUnion LLC, PO Box 2000, Chester PA 19016. The big three stop ~90% of identity takeover."),
    dict(key="freeze_chex", name="Chex Systems — freeze (banking)",
         domain="chexsystems.com", url="https://www.chexsystems.com/web/chexsystems/consumerdebit/page/securityfreeze/placefreeze/",
         hint="Phone 800-887-7652 · Mail: Chex Systems, Attn Security Freeze, 7805 Hudson Rd Ste 100, Woodbury MN 55125. Stops fraud on new bank accounts."),
    dict(key="freeze_innovis", name="Innovis — freeze (minor bureau)",
         domain="innovis.com", url="https://www.innovis.com/personal/securityFreeze",
         hint="Phone 800-540-2505 · Mail: Innovis Consumer Assistance, PO Box 26, Pittsburgh PA 15230-0026."),
    dict(key="freeze_lexisnexis", name="LexisNexis — freeze (minor bureau)",
         domain="lexisnexis.com", url="https://consumer.risk.lexisnexis.com/freeze",
         hint="Phone 800-456-1244 · Mail: LexisNexis Consumer Center, Attn Security Freeze, PO Box 105108, Atlanta GA 30348-5108."),
    dict(key="freeze_microbilt", name="MicroBilt Connect — freeze",
         domain="microbilt.com", url="https://www.microbilt.com/us/consumer-affairs",
         hint="Phone 888-222-7621 · Mail: MicroBilt/Connect, Attn Consumer Affairs, PO Box 440693, Kennesaw GA 30160. Select your state and follow the directions."),
    dict(key="freeze_nctue", name="NCTUE — freeze (minor bureau)",
         domain="nctue.com", url="https://www.nctue.com/Consumers",
         hint="Phone 866-349-5355 · Mail: NCTUE Security Freeze, PO Box 105561, Atlanta GA 30348."),
    dict(key="alert_equifax", name="Equifax — 7-year fraud alert",
         domain="equifax.com", url="https://www.equifax.com/personal/credit-report-services/credit-fraud-alerts/",
         hint="Pick the extended 7-year alert; needs proof of fraud (police report preferred, breach letters accepted). Freeze + alert together is the strongest combo."),
    dict(key="alert_experian", name="Experian — 7-year fraud alert",
         domain="experian.com", url="https://www.experian.com/fraud/center.html",
         hint="Extended 7-year option; see Equifax note on proof of fraud."),
    dict(key="alert_transunion", name="TransUnion — 7-year fraud alert",
         domain="transunion.com", url="https://www.transunion.com/fraud-alerts",
         hint="Extended 7-year option; wait for the mailed confirmation letter."),
    dict(key="prescreen_optout", name="OptOutPrescreen — FCRA mail-offer opt-out",
         domain="optoutprescreen.com", url="https://www.optoutprescreen.com/",
         hint="5-year online opt-out from pre-approved credit/insurance offer lists (FCRA §21). Print the form for a permanent one."),
]

# --------------------------------------------------------------------------- consumer reporting agencies
SCREENING = [
    dict(key="scr_aplus_property", name="A-Plus Property (Verisk)", domain="fcra.verisk.com",
         url="https://fcra.verisk.com/", hint="Insurance screening · 800-627-3487"),
    dict(key="scr_accurate_bg", name="Accurate Background", domain="accurate.com",
         url="https://www.accurate.com/my-background-check/", hint="Employment screening · 800-784-3911 (calling needs no account)"),
    dict(key="scr_accusourcehr", name="AccuSourceHR", domain="accusourcehr.com",
         url="https://www.accusourcehr.com/resources/applicant-resources/request-copy-of-your-report/", hint="Employment screening · 888-649-6272"),
    dict(key="scr_adp_screening", name="ADP Screening", domain="adpselect.com",
         url="https://www.adpselect.com/login/", hint="Employment screening · 800-367-5933 · click 'Applicant Resources'"),
    dict(key="scr_amrent", name="AmRent", domain="amrent.com", url="",
         hint="Rental screening · 888-898-6196 (phone only)"),
    dict(key="scr_appfolio", name="AppFolio", domain="appfolio.com",
         url="https://www.appfolio.com/consumer", hint="Rental screening · 866-359-3630"),
    dict(key="scr_asurint", name="Asurint", domain="asurint.com",
         url="https://www.asurint.com/candidates/request-a-copy", hint="Employment screening · 800-906-2034"),
    dict(key="scr_bg_checks", name="Background Checks Inc.", domain="backgroundchecksinc.com", url="",
         hint="Employment screening · 866-265-6602 (phone only)"),
    dict(key="scr_ccc_verify", name="CCC Verify", domain="cccverify.com", url="",
         hint="Employment screening · 855-901-3099 (phone only)"),
    dict(key="scr_certegy", name="Certegy", domain="askcertegy.com",
         url="https://www.askcertegy.com/FACT.jsp", hint="Financial history · 800-237-3826"),
    dict(key="scr_checkr", name="Checkr", domain="checkr.com",
         url="https://candidate.checkr.com/view#login", hint="Employment screening · 844-824-3257"),
    dict(key="scr_cic", name="CIC (Consumer Information Company)", domain="cicreports.com",
         url="https://www.cicreports.com/consumer-assistance/", hint="Rental screening · 888-316-4242"),
    dict(key="scr_cisive", name="Cisive", domain="cisive.com",
         url="https://www.cisive.com/request-a-copy-of-my-report", hint="Employment screening · 855-881-0716"),
    dict(key="scr_clarity", name="Clarity Services", domain="clarityservices.com",
         url="https://consumers.clarityservices.com/reports", hint="Financial history · 866-390-3118"),
    dict(key="scr_corelogic_rental", name="CoreLogic Rental Property Solutions", domain="corelogic.com", url="",
         hint="Rental screening · 888-333-2413 (phone only)"),
    dict(key="scr_teletrack", name="CoreLogic Teletrack", domain="corelogic.com",
         url="https://corelogic.com/support/teletrack-consumer-assistance", hint="Financial history · 800-729-6981"),
    dict(key="scr_crosscheck", name="CrossCheck", domain="cross-check.com",
         url="https://www.cross-check.com/consumers-check-writers", hint="Financial history · 800-843-0760"),
    dict(key="scr_datax", name="DataX", domain="dataxltd.com",
         url="https://consumers.dataxltd.com/annualCreditReport", hint="Financial history · 800-295-4790"),
    dict(key="scr_disa", name="DISA", domain="disaworks.disa.com",
         url="https://disaworks.disa.com/#/background-request/request-copy", hint="Employment screening · 281-673-2400"),
    dict(key="scr_drivers_history", name="Drivers History", domain="drivershistory.com",
         url="https://www.drivershistory.com/support/fcra-disclosure-statement", hint="Insurance screening · 855-694-1555"),
    dict(key="scr_early_warning", name="Early Warning Services", domain="earlywarning.com",
         url="https://www.earlywarning.com/consumer-information", hint="Financial history · 800-745-1560"),
    dict(key="scr_empinfo", name="EmpInfo", domain="empinfo.com", url="",
         hint="Employment screening · 800-274-9694 (phone only)"),
    dict(key="scr_experian_rent", name="Experian RentBureau", domain="experian.com",
         url="https://www.experian.com/rentbureau/rental-payment", hint="Rental screening · 877-704-4519"),
    dict(key="scr_factortrust", name="FactorTrust", domain="factortrust.com",
         url="https://www.factortrust.com/consumer/ReportRequest.aspx", hint="Financial history · 844-773-3321"),
    dict(key="scr_first_advantage", name="First Advantage", domain="fadv.com",
         url="https://fadv.com/candidates/free-report/", hint="Employment screening · 800-845-6004"),
    dict(key="scr_hireright", name="GIS / HireRight", domain="hireright.com",
         url="https://www.hireright.com/legal/do-not-sell-my-personal-information", hint="Employment screening · 866-265-4917"),
    dict(key="scr_global_payments", name="Global Payments (Factiva)", domain="globalpayments.com",
         url="https://www.globalpayments.com/about-us/contact-us/facta", hint="Financial history · 800-638-4600 x410"),
    dict(key="scr_infocubic", name="InfoCubic", domain="infocubic.com",
         url="https://infocubic.com/resources/applicant-resources", hint="Employment screening · 303-220-0169 (call or online form)"),
    dict(key="scr_iix", name="Insurance Information Exchange (Verisk)", domain="verisk.com",
         url="https://www.verisk.com/siteassets/iix/downloads/fcrarelease.pdf", hint="Insurance screening · 800-683-8553"),
    dict(key="scr_intellicorp", name="IntelliCorp", domain="intellicorp.net",
         url="https://consumer.intellicorp.net/", hint="Employment screening · 866-202-1436"),
    dict(key="scr_mib", name="MIB (Medical Information Bureau)", domain="mib.com",
         url="https://www.mib.com/request_your_record.html", hint="Medical history · 866-692-6901 — the one that follows you between insurers"),
    dict(key="scr_milliman", name="Milliman IntelliScript (RxHistories)", domain="rxhistories.com",
         url="https://www.rxhistories.com/for-consumers/", hint="Medical history · 877-211-4816"),
    dict(key="scr_ncc", name="NCC Reporting", domain="nccreports.com",
         url="https://www.nccreports.com/index.php?request", hint="Financial history · 800-421-2168"),
    dict(key="scr_openonline", name="OPENonline", domain="openonline.com",
         url="https://services.openonline.com/Pages/Compliance/RequestInformation.aspx", hint="Employment screening · 888-381-5656"),
    dict(key="scr_people_facts", name="People Facts", domain="peoplefacts.com",
         url="https://peoplefacts.com/get-your-report/", hint="Employment screening · 800-600-8999"),
    dict(key="scr_pre_employ", name="Pre-Employ", domain="pre-employ.com", url="",
         hint="Employment screening · 800-300-1821 ext 139 (phone only)"),
    dict(key="scr_realpage", name="RealPage", domain="realpage.com",
         url="https://www.realpage.com/support/consumer/", hint="Rental screening · 866-934-1124"),
    dict(key="scr_rentgrow", name="RentGrow", domain="rentgrow.com",
         url="https://www.rentgrow.com/learn-now/", hint="Rental screening · 800-898-1351"),
    dict(key="scr_retail_equation", name="Retail Equation", domain="theretailequation.com",
         url="https://www.theretailequation.com/", hint="Shopping-return history · 800-652-2331 — request a Return Activity Report for your DL number"),
    dict(key="scr_saferent", name="SafeRent Solutions", domain="saferentsolutions.com",
         url="https://saferentsolutions.com/request/", hint="Rental screening · 888-333-2413"),
    dict(key="scr_screening_reports", name="Screening Reports", domain="screeningreports.com", url="",
         hint="Rental screening · 866-389-4042 (phone only)"),
    dict(key="scr_social_intel", name="Social Intelligence", domain="socialintel.com",
         url="https://www.socialintel.com/privacy-policy/", hint="Employment / social-network screening · 888-748-3281"),
    dict(key="scr_sterling", name="Sterling", domain="sterlingcheck.com", url="",
         hint="Employment screening · 888-889-5248 (phone only)"),
    dict(key="scr_talx", name="TALX (The Work Number)", domain="theworknumber.com",
         url="https://employees.theworknumber.com/employment-data-report", hint="Employment / income verification · 866-604-6570"),
    dict(key="scr_uconfirm", name="TaxCreditCo / uConfirm", domain="uconfirm.com", url="",
         hint="Employment screening · 855-931-2792 — request a DSAR report"),
    dict(key="scr_telecheck", name="TeleCheck", domain="telecheck.com",
         url="https://getassistance.telecheck.com/consumer-file-report/", hint="Financial history · 800-366-2425"),
    dict(key="scr_tu_rental", name="TransUnion Rental Screening", domain="transunion.com", url="",
         hint="Rental screening · 866-775-0961 (phone only)"),
    dict(key="scr_truework", name="Truework", domain="truework.com",
         url="https://app.truework.com/letter", hint="Income verification · 833-878-3967 — only if your employer uses it"),
    dict(key="scr_universal_bg", name="Universal Background Screening", domain="universalbackgroundscreening.com", url="",
         hint="Employment screening · 877-263-8033 (phone only)"),
]

# --------------------------------------------------------------------------- credential exposure services
# method: 'api'    — live check possible with the HIBP key from the Footprint page
#         'mailto' — removal is an email; we pre-fill subject+body, you send from the exposed address
#         'form'   — removal happens on their site (account or one-off form)
EXPOSURE = [
    dict(key="exp_hibp", name="Have I Been Pwned",
         search="https://haveibeenpwned.com/?searchMode=emailForm&q={email}",
         method="api",
         optout_url="https://haveibeenpwned.com/OptOut",
         note="Free: open the OptOut page, verify in your browser, then choose the opt-out method via the confirmation email HIBP sends you. A HIBP API key (Footprint page) adds a live breach check here — the opt-out itself cannot be automated (HIBP gates it behind browser verification)."),
    dict(key="exp_dehashed", name="DeHashed",
         search="https://dehashed.com/search?query={email}",
         method="form", optout_url="https://dehashed.com/",
         note="Free burner account → search → 'Request entry removal' under each result → confirm in each email."),
    dict(key="exp_leakcheck", name="LeakCheck",
         search="https://leakcheck.net/?s={email}",
         method="mailto", email="removal@leakcheck.net",
         subject="Removal request — {email}",
         body="Hello,\n\nPlease remove all entries associated with the email address {email} from LeakCheck. I would like my exposed credentials deleted from your lookup service.\n\nSent from the affected address as requested.\n\nThank you."),
    dict(key="exp_psbdmp", name="PSBDMP",
         search="https://psbdmp.com/?s={email}",
         method="mailto", email="admin@psbdmp.ws",
         subject="Removal request — {email}",
         body="Hello,\n\nPlease remove all entries associated with the email address {email} from PSBDMP.\n\nThank you."),
    dict(key="exp_intelx", name="IntelX",
         search="https://intelx.io/search?q={email}",
         method="form", optout_url="https://intelx.io/abuse",
         note="Search, then open the abuse form and paste the URLs of any 'Full Data' links found."),
    dict(key="exp_hudsonrock", name="HudsonRock",
         search="https://www.hudsonrock.com/?s={email}",
         method="mailto", email="hello@hudsonrock.com",
         subject="Removal request — {email}",
         body="Hello,\n\nPlease remove all entries associated with the email address {email} from HudsonRock. If this address is not answered, I will use your contact page.\n\nThank you.",
         fallback_url="https://www.hudsonrock.com/contact"),
    dict(key="exp_leak_lookup", name="Leak-Lookup",
         search="https://leak-lookup.com/?s={email}",
         method="mailto", email="info@leak-lookup.com",
         subject="Removal request — {email}",
         body="Hello,\n\nPlease remove all entries associated with the email address {email} from Leak-Lookup. Sent from the affected address as requested.\n\nThank you."),
    dict(key="exp_hackcheck", name="HackCheck",
         search="https://hackcheck.io/?s={email}",
         method="mailto", email="support@hackcheck.io",
         subject="Removal request — {email}",
         body="Hello,\n\nPlease remove all entries associated with the email address {email} from HackCheck. Sent from the affected address as requested.\n\nThank you."),
    dict(key="exp_breachdirectory", name="Breach Directory",
         search="https://breachdirectory.org/?s={email}",
         method="form", optout_url="https://breachdirectory.org/deletemydata",
         note="Search, then start the removal process on their deletemydata page."),
    dict(key="exp_leakpeek", name="LeakPeek",
         search="https://leakpeek.com/?s={email}",
         method="mailto", email="support@leakpeek.com",
         subject="Removal request — {email}",
         body="Hello,\n\nPlease remove all entries associated with the email address {email} from LeakPeek.\n\nThank you."),
]

# --------------------------------------------------------------------------- archive sites
ARCHIVE_TODAY_IPS = ["198.245.53.182", "37.1.213.27", "5.188.0.77"]

DMCA_BODY = (
    "{name} is the owner and sole copyright holder of {domain}. This letter is official "
    "notification under Section 512(c) of the Digital Millennium Copyright Act (\"DMCA\"), "
    "seeking removal of the aforementioned material from your servers. {site} does not have "
    "any right or permission to reproduce, sell or display this website in any way, shape or "
    "form. I provide this notice in good faith and with the reasonable belief that rights I "
    "own are being infringed. Under penalty of perjury I certify that the information "
    "contained in the notification is both true and accurate.")


def _mailto(to: str, subject: str, body: str) -> str:
    return "mailto:" + to + "?subject=" + urllib.parse.quote(subject) + "&body=" + urllib.parse.quote(body)


def build_mailto(service: dict, email: str) -> str | None:
    """Pre-filled removal email for a mailto-style exposure service (None if n/a)."""
    if service.get("method") != "mailto" or not email:
        return None
    return _mailto(service["email"],
                   service["subject"].format(email=email),
                   service["body"].format(email=email))


def scan_archive_org(domain: str) -> dict:
    """Count + date-range of archive.org captures for a domain via the CDX API.

    Returns {'ok': bool, 'captures': int, 'first': str, 'last': str, 'note': str}.
    Never raises — a failed scan degrades to a note plus the manual search link.
    """
    d = domain.strip().lower().removeprefix("http://").removeprefix("https://").split("/")[0]
    out = {"ok": False, "captures": 0, "first": "", "last": "",
           "search_url": f"https://web.archive.org/web/*/https://{d}", "note": ""}
    try:
        # No `limit`: the CDX API's limit=-N means "last N rows", so limit=-1
        # would return a single capture. collapse=timestamp:6 keeps one row per
        # month, so `captures` = months with captures (a sizeable domain can
        # have thousands of raw captures).
        r = httpx.get("https://web.archive.org/cdx/search/cdx",
                      params={"url": d, "output": "json", "collapse": "timestamp:6"},
                      headers=page_headers(), timeout=30)
        if r.status_code != 200:
            out["note"] = f"CDX API returned HTTP {r.status_code} — use the search link instead."
            return out
        rows = r.json()
        # header row first: urlkey timestamp original mimetype statuscode digest length
        data = rows[1:] if rows and rows[0][0] == "urlkey" else rows
        out["captures"] = len(data)
        if data:
            out["first"] = data[0][1][:8]
            out["last"] = data[-1][1][:8]
        out["ok"] = True
    except Exception as e:  # noqa: BLE001 — network/parse problems degrade gracefully
        out["note"] = f"CDX scan failed ({type(e).__name__}) — use the search link instead."
    return out


_WAYBACK_CACHE: dict = {}
_WAYBACK_TTL = 3600  # snapshots don't move faster than an hour, and CDX is polite-shared


def wayback_check(url: str) -> dict:
    """Is this exact URL still retrievable from the Wayback Machine? (P2 remainder,
    v0.4.31 — the takedown kit above is domain-level; this is URL-level.)

    CDX with limit=-5 returns the five MOST RECENT captures (CDX sorts ascending and
    limit=-N means "last N rows" — same trick as scan_archive_org's comment). We report
    what we see and say "5+" when the window is full, instead of pretending to know the
    true count. Never raises: a failed check degrades to a note plus the manual links.

    Archive.md (archive.today) is deliberately NOT probed server-side — it answers
    datacenter IPs with CAPTCHAs, so a server-side probe would lie. The result carries
    the archive.ph/newest link instead: one click in the user's own browser, where any
    CAPTCHA is theirs to solve (the same honest-door rule as Mojeek in v0.4.25).
    """
    import time as _t
    u = (url or "").strip()
    if not u.startswith(("http://", "https://")):
        return {"ok": False, "url": u, "archived": False, "captures": 0,
                "note": "not a URL", "search_url": "", "archive_md_url": ""}
    now = _t.time()
    hit = _WAYBACK_CACHE.get(u.lower())
    if hit and now - hit[0] < _WAYBACK_TTL:
        return dict(hit[1])
    out = {"ok": False, "url": u, "archived": False, "captures": 0, "first": "",
           "last": "", "latest_url": "", "more": False,
           "search_url": f"https://web.archive.org/web/*/{u}",
           "archive_md_url": f"https://archive.ph/newest/{u}", "note": ""}
    try:
        r = httpx.get("https://web.archive.org/cdx/search/cdx",
                      params={"url": u, "output": "json", "limit": "-5"},
                      headers=page_headers(), timeout=20)
        if r.status_code != 200:
            out["note"] = f"CDX API returned HTTP {r.status_code} — use the links instead."
        else:
            rows = r.json()
            data = rows[1:] if rows and rows[0][0] == "urlkey" else (rows or [])
            if data:
                out.update(ok=True, archived=True, captures=len(data),
                           first=data[0][1][:8], last=data[-1][1][:8],
                           more=len(data) >= 5,
                           latest_url=f"https://web.archive.org/web/{data[-1][1]}/{u}")
            else:
                # The check SUCCEEDED — the answer is simply "no". ok means "the
                # check completed", not "something was found" (WB.4 caught this).
                out["ok"] = True
                out["note"] = "No captures — this URL is not (yet) in the Wayback Machine."
    except Exception as e:  # noqa: BLE001 — degrade to note + manual links, never raise
        out["note"] = f"Wayback check failed ({type(e).__name__}) — use the links instead."
    _WAYBACK_CACHE[u.lower()] = (now, dict(out))
    return dict(out)


def wayback_sweep(urls: list) -> list:
    """Batch door for the Footprint sweep button — caller caps the list."""
    return [wayback_check(u) for u in (urls or [])[:25]]


def archive_plan(domain: str, name: str = "") -> dict:
    """Everything needed to take a domain off the web archives.

    Live archive.org scan + generated prevention snippets + pre-filled emails.
    """
    d = domain.strip().lower().removeprefix("http://").removeprefix("https://").split("/")[0]
    who = name or "(your name)"
    org_scan = scan_archive_org(d)

    verify_txt = "please remove from archive.org"
    robots = "User-agent: archive.org_bot\nDisallow: /\n"
    noarchive_meta = '<meta name="robots" content="noarchive">'
    htaccess_block = ("RewriteEngine On\n"
                      "RewriteCond %{HTTP_USER_AGENT} (archive.org_bot) [NC]\n"
                      "RewriteRule .* - [R=403,L]\n")
    archive_today_deny = ("order allow,deny\n" +
                          "\n".join(f"Deny from {ip}" for ip in ARCHIVE_TODAY_IPS) +
                          "\nallow from all")

    org_subject = f"Domain Removal — {d}"
    org_body = (
        f"I am {who}, owner of {d}. I'm officially requesting the immediate removal of my "
        f"site from all archive.org products. The 'User-agent: archive.org_bot / Disallow: /' "
        f"code present in our robots.txt file is not being honored. It can be seen at:\n\n"
        f"https://{d}/robots.txt\n\nI am requesting removal of {d} from all stored dates, "
        f"including today, and all days going forward. I have been the sole owner of this "
        f"domain since inception. I have sent this message from an address hosted at the "
        f"domain which should be removed. I have also placed a confirmation message at:\n\n"
        f"https://{d}/verify.txt\n\nThank you for your prompt attention.\n\nDMCA Notice:\n\n"
        + DMCA_BODY.format(name=who, domain=d, site="Archive.org")
    )
    at_body = (
        f"I am the owner of {d} and respectfully request removal of this capture and all "
        f"other captures from {d}.\n\nDMCA Notice:\n\n"
        + DMCA_BODY.format(name=who, domain=d, site="Archive.Today")
    )

    return {
        "domain": d,
        "archive_org": org_scan,
        "snippets": {
            "verify_txt": verify_txt,
            "robots": robots,
            "noarchive_meta": noarchive_meta,
            "htaccess_block": htaccess_block,
            "archive_today_deny": archive_today_deny,
        },
        "links": {
            "org_search": f"https://web.archive.org/web/*/https://{d}",
            "today_search": f"https://archive.ph/newest/{d}",
            "today_abuse": "https://archive.ph/report",
        },
        "emails": {
            "org": _mailto("info@archive.org", org_subject, org_body),
            "org_dmca_fallback": _mailto("info@archive.org", f"DMCA takedown — {d}", at_body.replace("Archive.Today", "Archive.org")),
            "today_dmca": _mailto("webmaster@archive.today", f"DMCA takedown — {d}", at_body),
        },
    }
