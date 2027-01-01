"""Reverse phone-lookup detection — opt-in consent-based checking.

Queries major phone-lookup sites with the user's number to confirm which
sites list it. This is an opt-in feature (the user must check a box knowing
the tradeoff: querying a site enables it to log that this number was searched).

The alternative — out-of-band detection via web search + breach checks — is
already part of Footprint; this module adds direct confirmation.
"""
from __future__ import annotations

import re
import time
from typing import Callable

import httpx

from .browser import api_headers


# Curated list of phone-lookup sites to query.
# Each entry: {name, domain, search_url, check_pattern, needs_browser}
# - search_url: the URL to query with the phone number (may include {phone} placeholder)
# - check_pattern: regex that indicates a hit when found in the response
# - needs_browser: if True, the site requires a real browser session (captcha, JS, etc.)
PHONE_LOOKUP_SITES = [
    {
        "name": "Whitepages",
        "domain": "whitepages.com",
        "search_url": "https://www.whitepages.com/phone/{phone}",
        "check_pattern": r"(?i)(caller name|phone number|address|carrier)",
        "needs_browser": False,
        "note": "Major carrier-backed lookup",
    },
    {
        "name": "Spokeo",
        "domain": "spokeo.com",
        "search_url": "https://www.spokeo.com/{phone}",
        "check_pattern": r"(?i)(name:|address:|phone:|age:)",
        "needs_browser": False,
        "note": "People-search aggregator",
    },
    {
        "name": "BeenVerified",
        "domain": "beenverified.com",
        "search_url": "https://www.beenverified.com/phone/{phone}",
        "check_pattern": r"(?i)(report|name|address|carrier)",
        "needs_browser": False,
        "note": "Background-check service",
    },
    {
        "name": "Intelius",
        "domain": "intelius.com",
        "search_url": "https://www.intelius.com/phone/{phone}",
        "check_pattern": r"(?i)(phone report|name|address)",
        "needs_browser": False,
        "note": "Public records aggregator",
    },
    {
        "name": "Truecaller",
        "domain": "truecaller.com",
        "search_url": "https://www.truecaller.com/search/{phone}",
        "check_pattern": r"(?i)(caller|name|spam|verified)",
        "needs_browser": True,
        "note": "Community caller-ID app — manual opt-out only",
    },
    {
        "name": "USPhoneBook",
        "domain": "usphonebook.com",
        "search_url": "https://www.usphonebook.com/{phone}",
        "check_pattern": r"(?i)(name|address|phone)",
        "needs_browser": False,
        "note": "Phone directory",
    },
    {
        "name": "ReversePhoneLookup",
        "domain": "reversephonelookup.com",
        "search_url": "https://www.reversephonelookup.com/{phone}",
        "check_pattern": r"(?i)(report|name|carrier)",
        "needs_browser": False,
        "note": "Reverse lookup service",
    },
    {
        "name": "CellRevealer",
        "domain": "cellrevealer.com",
        "search_url": "https://cellrevealer.com/{phone}",
        "check_pattern": r"(?i)(carrier|owner|name)",
        "needs_browser": False,
        "note": "Carrier lookup",
    },
    {
        "name": "SpyDialer",
        "domain": "spydialer.com",
        "search_url": "https://www.spydialer.com/{phone}",
        "check_pattern": r"(?i)(caller|spam|name)",
        "needs_browser": False,
        "note": "Spam caller database",
    },
    {
        "name": "PhoneLookup.com",
        "domain": "phonelookup.com",
        "search_url": "https://www.phonelookup.com/{phone}",
        "check_pattern": r"(?i)(name|address|carrier)",
        "needs_browser": False,
        "note": "Phone directory",
    },
    {
        "name": "800Notes",
        "domain": "800notes.com",
        "search_url": "https://www.800notes.com/{phone}",
        "check_pattern": r"(?i)(reports|calls|spam)",
        "needs_browser": False,
        "note": "User-reported spam database",
    },
    {
        "name": "Nuwber",
        "domain": "nuwber.com",
        "search_url": "https://www.nuwber.com/phone/{phone}",
        "check_pattern": r"(?i)(name|address|report)",
        "needs_browser": False,
        "note": "People-search service",
    },
    {
        "name": "Radaris",
        "domain": "radaris.com",
        "search_url": "https://radaris.com/p/{phone}",
        "check_pattern": r"(?i)(name|address|phone)",
        "needs_browser": False,
        "note": "People-search aggregator",
    },
    {
        "name": "FastPeopleSearch",
        "domain": "fastpeoplesearch.com",
        "search_url": "https://www.fastpeoplesearch.com/{phone}",
        "check_pattern": r"(?i)(name|address|phone)",
        "needs_browser": False,
        "note": "Fast people search",
    },
    {
        "name": "Sync.me",
        "domain": "sync.me",
        "search_url": "https://www.sync.me/{phone}",
        "check_pattern": r"(?i)(name|address|social)",
        "needs_browser": False,
        "note": "Social media lookup",
    },
]


def check_phone_lookup(
    phone: str,
    progress: Callable[[str], None] | None = None,
) -> list[dict]:
    """Query phone-lookup sites to confirm which ones list this number.
    
    Args:
        phone: The phone number to check (will be normalized to digits)
        progress: Optional progress callback
        
    Returns:
        List of dicts with keys:
        - site: site name
        - domain: site domain
        - listed: bool (True if site returned a hit, False if clean, None if error/unknown)
        - note: human-readable explanation
        - url: the search URL used
        
    Raises:
        No exceptions — errors are caught per-site and returned as listed=None.
    """
    # Normalize phone to digits only
    digits = re.sub(r"\D", "", phone)
    if len(digits) < 10:
        return [{"site": "error", "listed": None, "note": "Phone number must have at least 10 digits"}]
    
    results = []
    
    for site in PHONE_LOOKUP_SITES:
        site_name = site["name"]
        if progress:
            progress(f"Checking {site_name}…")
        
        # Build the search URL
        search_url = site["search_url"].format(phone=digits)
        
        try:
            # Query the site
            with httpx.Client(
                headers=api_headers(),
                timeout=10.0,
                follow_redirects=True,
            ) as client:
                resp = client.get(search_url)
                
                # Check if the site is reachable
                if resp.status_code == 404:
                    results.append({
                        "site": site_name,
                        "domain": site["domain"],
                        "listed": False,
                        "note": "No listing found",
                        "url": search_url,
                    })
                    continue
                
                if resp.status_code >= 400:
                    results.append({
                        "site": site_name,
                        "domain": site["domain"],
                        "listed": None,
                        "note": f"HTTP {resp.status_code}",
                        "url": search_url,
                    })
                    continue
                
                # Check if the site requires a browser
                if site.get("needs_browser"):
                    results.append({
                        "site": site_name,
                        "domain": site["domain"],
                        "listed": None,
                        "note": site.get("note", "Manual check required"),
                        "url": search_url,
                    })
                    continue
                
                # Hit = the site's listing markers AND the number itself on the
                # page. The pattern alone is too weak (a login wall or cookie
                # banner containing "name"/"address" would fake a confirmation);
                # a real listing shows the digits — formatted or not — so the
                # last 7 must appear in the digit-normalized body. Direct
                # evidence, not vibes: the same honesty rule as Footprint's
                # evidence-verified exposures (v0.6.13).
                content = resp.text
                pattern = site["check_pattern"]
                body_digits = re.sub(r"\D", "", content)
                tail7 = digits[-7:]
                if re.search(pattern, content.lower()) and tail7 in body_digits:
                    results.append({
                        "site": site_name,
                        "domain": site["domain"],
                        "listed": True,
                        "note": "Listing confirmed",
                        "url": search_url,
                    })
                else:
                    results.append({
                        "site": site_name,
                        "domain": site["domain"],
                        "listed": False,
                        "note": "No listing found",
                        "url": search_url,
                    })
        
        except httpx.TimeoutException:
            results.append({
                "site": site_name,
                "domain": site["domain"],
                "listed": None,
                "note": "Timeout — site did not respond",
                "url": search_url,
            })
        except Exception as e:
            results.append({
                "site": site_name,
                "domain": site["domain"],
                "listed": None,
                "note": f"Error: {type(e).__name__}",
                "url": search_url,
            })
        
        # Rate-limit: pause between requests
        time.sleep(1.5)
    
    return results


def format_phone_lookup_results(results: list[dict]) -> str:
    """Format phone-lookup results for display.
    
    Args:
        results: Output from check_phone_lookup()
        
    Returns:
        Human-readable summary
    """
    if not results:
        return "No phone-lookup checks performed."
    
    listed = [r for r in results if r.get("listed") is True]
    clean = [r for r in results if r.get("listed") is False]
    unknown = [r for r in results if r.get("listed") is None]
    
    lines = []
    
    if listed:
        lines.append(f"⚠ {len(listed)} site(s) list this number:")
        for r in listed:
            lines.append(f"  - {r['site']} ({r['domain']})")
            lines.append(f"    {r['url']}")
    
    if clean:
        lines.append(f"\n✓ {len(clean)} site(s) — no listing found")
    
    if unknown:
        lines.append(f"\n? {len(unknown)} site(s) — manual check required")
        for r in unknown:
            lines.append(f"  - {r['site']}: {r['note']}")
    
    return "\n".join(lines)


if __name__ == "__main__":
    # CLI test
    import sys
    if len(sys.argv) < 2:
        print("Usage: python phone_lookup.py <phone-number>")
        sys.exit(1)
    
    phone = sys.argv[1]
    print(f"Checking {phone} against {len(PHONE_LOOKUP_SITES)} phone-lookup sites...\n")
    
    results = check_phone_lookup(phone, progress=lambda msg: print(msg))
    print("\n" + "="*60)
    print(format_phone_lookup_results(results))
