<!-- GENERATED FILE — do not hand-edit. Lethean release history: one
     user-facing bullet per change. The in-app changelog card is generated
     from this file. -->

# Lethean changelog

## v1.11.0 — 2027-01-02
- Network port scan fixed: a scanning bug made every port report as closed, so the feature could never show what’s actually listening on your machine. A behavioral test now proves it against a real open port.
- Credential-exposure check fixed: the HIBP breach lookup queried an endpoint that doesn’t exist, silently reporting “no breaches” for every email. It now uses the documented API and returns real results — breach names and the data classes leaked — and identifies itself as Lethean instead of masquerading as a browser.
- The HIBP “one-click opt-out” button is gone: it called an API HIBP doesn’t offer. The HIBP row now links straight to their opt-out page — finishing it requires browser verification plus a confirmation link HIBP emails you, by their design; no in-app automation can complete that step.
- Wallets: BTC balance checks now fall back to mempool.space when the legacy blockchain.info endpoint fails, instead of reporting nothing.
- Backups: exporting a sealed database no longer leaves an unencrypted copy of it in the temp folder; importing a backup gained zip-bomb protection (entry-count and uncompressed-size caps) plus a 256 MiB upload cap.
- Hardening: links that come from the web (search results, platform URLs, update pages) now refuse non-web schemes; a click-handler bug in reverse image search that could run a crafted media URL as script is fixed; profile-initial avatars escape their content.
- Broker opt-out submissions now refuse maliciously encoded responses and cap response sizes — protection against a class of attack in the HTTP library that has no upstream fix yet.
- The seven language catalogs were updated to match: no promised “one-click” automation that doesn’t exist, and an honest description of how the HIBP opt-out really works.
- Phone lookups: dropped a directory entry that only redirected to another site already on the list (15 → 14 sites), so every query hits a distinct service.
- The three internet-facing actions (domain probe, Shodan exposure check, public-IP check) now ask in an in-app dialog instead of a browser popup — some browsers and automated tools dismiss the popup as “cancel”, which looked like the button doing nothing.
- Connecting an account can never land on the wrong profile: if the app can’t match a sign-in response to the profile that started it, it now asks you to start the connection again instead of completing it on the default profile.
- Court records no longer claim to be connected when they can’t search: the connector says “not ready — set your name on the Footprint page” until a name is set, instead of reporting “authenticated” while able to do nothing.
- The home-domain exposure check moved to the top of the Footprint page, right under “Your identity” — it used to sit at the very bottom, below the exposures table, where it was easy to miss.
- The backup “Import / restore” card now says up front that credentials and machine-local settings don’t travel with a backup: after restoring on another machine you re-enter credentials and re-confirm consents; profiles, items and history come across.
- Under-the-hood hardening from the January audit: every web scraper now shares the same anti-malformed-response guards, the app’s own identity string can no longer go stale, dead translation keys were removed from all seven language catalogs, and the publish pipeline gained an executable check that no internal development notes ever ship.

## v1.10.0 — 2027-01-02
- Footprint and Search Engines are now one page with two tabs — Exposure (the scan) and Removal (IndexNow notifications and the Google removal queue) — because both answer “where do I show up?”, one for finding it and one for fixing it. The old Search Engines link still works and lands on the Removal tab.
- Names now match the way people actually write them: a hyphenated surname matches a listing that drops the hyphen, accented names match un-accented pages and vice versa, and an initial or suffix no longer blocks a match against the full form. Search and the exposure scan share one matcher, so they can’t disagree about what’s yours.
- Wayback sweep results get their own titled, collapsible card (“3 / 25 archived”) instead of blending into the exposures table — un-archived URLs tuck away, so you see at a glance what’s worth opening.

## v1.9.2 — 2027-01-02
- Phone searches now sweep every formatting a listing might use: as you typed it, digits-only “8025954202”, dashed “802-595-4202”, parenthesized “(802) 595-4202”, and country-code forms (“+1…”). Search engines index each formatting as different text, so each is queried separately — no more gaps when a site formats the number differently than you typed it.

## v1.9.1 — 2027-01-02
- A check you just cleared is now given a moment to finish rendering before its results are read — the scan no longer parses a half-painted page right after a successful clear.
- Bot-check pages you can’t actually act on (no checkbox, button, or captcha to click) now give up within 20 seconds instead of waiting the full 2 minutes — and say so. Pages with a real, clickable challenge still get the full wait.

## v1.9.0 — 2027-01-02
- Fixed: completing a bot check in the visible window is now recognized. The scan used to keep reporting “still blocked” after you cleared the check — detection matched script names that also appear on cleared pages, and it treated the redirect right after your clear as “window closed”. Detection now uses the challenge page’s address, status code and real challenge wording, and it keeps waiting through the redirect.
- One engine timing out no longer steals the window from the others — each blocked engine gets its own chance to open the visible window (this was why ecosia never popped up after google timed out).
- The assist window now stays open for the whole scan and closes itself at the end; if you close it yourself, the scan won’t pop windows again during that scan.
- The bot-check fallback is now one shared mechanism across the app (Search Engines and Footprint scans), so no scraper silently fails on a bot wall anymore.
- New engines through the real-browser path: Brave, Startpage and Mojeek join the roster — blocked engines get the full ladder (invisible browser → visible window → clearance remembered).
- AI summary blobs above search results no longer matter: results are extracted position-independently, so the organic results below the blob are always captured.

## v1.8.1 — 2027-01-02
- Search Engines bot-check fallback now actually opens a visible window when the headless browser retry is still blocked — complete the check there and the scan continues.
- Cleared checks are remembered: the assist browser keeps a persistent profile, so a check you cleared once won’t be asked again on later scans.
- If a check isn’t completed within 2 minutes the window closes and the scan carries on with the remaining engines — and it won’t pop the window again during that scan.
- Google’s IP-reputation wall keeps its zero-click remedy: the free Custom Search key (Search Engines settings).

## v1.8.0 — 2027-01-02
- Footprint scans now search the web for every handle you list, so profiles on platforms that block direct checks (Instagram, Facebook, X, TikTok…) show up when search engines index them.
- Fixed a verification bug that silently discarded every handle result: the evidence filter didn’t recognize the handle label, so profiles the engines DID find were thrown away.
- Handle platform checks expanded from 8 to 16: Reddit, Pinterest, Tumblr, Vimeo, SoundCloud, Dev.to, Medium and Linktree join the existing platforms.
- Phone numbers are now searched in both the format you typed and digits-only, so “(512) 555-0142” and “5125550142” both find their listings.
- Scan progress now shows what is searched where: engine names on every web search, and targeted sweeps name the leak surface (paste sites, cloud buckets, documents).
- The animated tour at the top of the README now uses the full-resolution screenshots — no more cut-off page views.

## v1.7.5 — 2027-01-02
- Search Engines scans now recover from bot checks: when an engine blocks the lightweight fetcher, the same query is retried in a real browser and the results appear normally.
- When even the browser can’t get past a wall, the scan says so clearly and points at the fix (for Google: the free Custom Search key) instead of silently returning nothing.

## v1.7.4 — 2027-01-02
- Search Engines scans now find results that list your name in a different order — court records and news print it “Last, First”, and the old exact-match filter threw every genuine hit away.
- Searches show what each engine is doing: blocks and errors (for example “Google served a bot-check page — set the Custom Search key”) appear live instead of the list silently coming back empty.

## v1.7.3 — 2027-01-01
- Account-status updates no longer hang on slow sites: the platform list answers within seconds, and a connector on a slow site shows an honest “checking…” status that fills itself in moments later — no manual refresh needed.
- Recently confirmed statuses are reused for a short while while fresh checks run in the background, so the app stays instant even with many connectors configured.
- A connector that is already being checked is never probed twice at the same time, so throttled sites are not hammered by repeated refreshes.

## v1.7.2 — 2027-01-01
- README overhaul: “Why this exists” now leads, with step-by-step install guides for Windows, macOS, Fedora, Arch, Debian and Ubuntu, clone-or-download instructions and a full inventory of the CLI arguments and server environment variables.
- Screenshots recaptured against a richer sanitized demo instance: a populated Accounts All tab, a cleanup preview with real matches, phone-lookup hits, the web-archive capture plan, credential-exposure states, stored-image cards and extra broker opt-out states.
- New animations replace the separate stills: the first-run wizard (profile creation plus the delete/keep-Default popup), settings tabs with privacy and appearance merged in, network plus your-device, and the data-hygiene tabs — and the hero tour now holds each view long enough to read.
- Fixes the network “What changed?” scan-diff card crashing on open (the UI read a field name the API never returned).

## v1.7.1 — 2027-01-01
- Deleted profiles now stay deleted for good: a write aimed at a profile that no longer exists is refused with an error instead of silently recreating it.
- Fixes hidden rows of data reappearing under a deleted profile name (the default profile in particular) after you removed it.
- Browsing without an explicit profile selection is unchanged — the app, the CLI and deep links keep working exactly as before.

## v1.7.0 — 2027-01-01
- Public Footprint: identities are now a table — one row per identity (home, work, an alias), each with label, name, email, phone, address and usernames; ＋ adds a row, ✕ removes it.
- Every identity is scanned separately, and each footprint hit is tagged with the identity that found it.
- Your existing saved identity becomes the first row automatically — nothing to re-enter.
- API keys, region and the auto-rescan / phone-lookup toggles stay profile-wide — account-level settings, never per row.
- Multi-identity scans show an honest heads-up first: N identities means roughly N× the checks, and free API tiers are rate-limited per key.
- Profile exports carry the full identity list.

## v1.6.0 — 2026-12-31
- Adults catalog wave 2: Stripchat added — verified DMCA takedown, content-takedown service and support routes.
- Adults catalog wave 2: BongaCams added — verified DMCA notice form, complaints form and data-deletion contact.
- Both cards carry the account-deletion, DMCA takedown and NCII templates; final submits stay human.
- Crypto Wallets: new nav page — track as many Bitcoin, Litecoin, Ethereum, Dogecoin or BNB Chain addresses as you like, with one-click balance, transaction count and last activity plus explorer links.
- Wallet chain is auto-detected from the address format; detection-only by design — blockchains can’t be deleted from, so the monitor surfaces what’s there and you decide the next step.
- Footprint and Search Engines scans now show an animated progress bar with a live step counter.
- Fixed a navigation glitch where a slow-loading page could briefly replace the page you had just opened.

## v1.5.0 — 2026-12-31
- Network scanner: stealth toggle pauses scheduled sweeps (manual scans still work)
- Network scanner: MAC-rotation detection — same IP + new MAC flags a device swap
- Network scanner: diff view across archived snapshots
- Network scanner: opt-in per-device port deep-dives
- Network scanner: mDNS/SSDP service inventory
- Footprint: home-domain exposure — Certificate Transparency subdomains + an open-server probe
- Footprint: phone numbers join the paste-site leak sweep
- Footprint: handles checked on paste sites (where handles actually leak)
- Footprint: crypto wallets get an on-chain balance/transaction check
- Archived videos: 📹 metadata check — GPS, device model, creation time — with a strip-before-sharing warning

## v1.4.4 — 2026-12-30
- Fixed: requests with no profile selected answered 404 “Unknown profile” on older databases
- “default” is now an implicit profile; named profiles still validate against the stored list

## v1.4.3 — 2026-12-30
- Search Engines scans always archive their full findings — the preview cap trims cleanup, never the archive

## v1.4.2 — 2026-12-30
- Retired the dead search-engines account page; old deep links land on the Data → Search Engines tool

## v1.4.1 — 2026-12-30
- Screenshots + demo tour now show the real Search Engines page; #/se deep links and reloads fixed

## v1.4.0 — 2026-12-30
- eBay connector (browser-assisted): log in through a cookie door, active listings scraped from your selling page
- Per-listing End flows: row-scoped clicks, confirm, verify — or name the failed step
- Destructive clicks are never retried; captcha walls are named, not passed
- Account closure stays manual (captcha-walled privacy portal)

## v1.3.0 — 2026-12-30
- Reddit frictionless door: Connect harvests your session from a visible window; cleanup uses the site’s own endpoints
- Blocked traffic answers 403 and is reported verbatim — no faked success
- eBay plan: browser-assisted listing management added alongside the official API path

## v1.2.1 — 2026-12-30
- eBay feasibility gate closed: verdict is feasible — the connector becomes its own roadmap item

## v1.2.0 — 2026-12-30
- In-app Quick Start & FAQ: lazy-loaded screenshots on six key pages, captions in all eight locales

## v1.1.0 — 2026-12-30
- Frictionless login sweep: live-session connectors open a handoff door — log in visibly, the app picks up what it needs
- Discord reads its token from the window; X, LinkedIn and Steam take session cookies; 22 of 54 connectors now carry a door
- API/OAuth/password platforms stay setup-only by design — and their hints say so honestly

## v1.0.2 — 2026-12-30
- Roadmap hygiene: live-IP validation signed off, public repo published, shipped items retired

## v1.0.1 — 2026-12-30
- Fixed: the adults “watch & prefill” button had its open/close logic inverted
- LTHEAN_HEADLESS=1 forces headless windows for automated runs — no flashes on your desktop

## v1.0.0 — 2026-12-30
- First public release: security + dependency audit, secret sweep, server hardening, dead-code sweep
- Public README + demo screenshots re-shot from a seeded demo identity — never real data
- Activity audit trail (Settings → Logs): every state-changing action + browser window, machine-local, never exported
- Fixed: the reverse phone-lookup checkbox never persisted
- Fixed: blank page on every load — Home paints instantly instead of waiting on 54 connector checks
- Fixed: accounts showing 0 — unconfigured connectors answer locally; only configured ones probe
- Dependencies install on first run, including the browser engine — no manual installs

## v0.6.28 — 2026-12-29
- Opt-in reverse phone-lookup check in Footprint (off by default, tradeoff stated)
- Confirmed listings become Footprint rows + a Phone lookup tab cross-referenced with broker opt-outs
- Your number only leaves the machine when the checkbox says yes

## v0.6.25 — 2026-12-24
- Visible-browser handoff extended to all 12 cookie-auth connectors; token/OAuth connectors are refused — there is no cookie to harvest

## v0.6.24 — 2026-12-24
- One-click visible retry when a captcha blocks a broker opt-out — solve it in the window; the flow waits up to five minutes

## v0.6.23 — 2026-12-24
- Handoff browser: login/captcha walls open a visible window you control; cookies are harvested on success, never echoed to the UI

## v0.6.22 — 2026-12-24
- Account counts now agree everywhere — one predicate behind badge, pills and header (fixed a 53-vs-54 split)
- eBay verdict recorded: its deletion portal is captcha-walled, so no connector ships against unvetted selectors yet

## v0.6.21 — 2026-12-24
- Amazon connector (wave 2): vetted deletion flow; the email/SMS confirmation stays a human step by construction
- New Shopping & commerce accounts tab

## v0.6.20 — 2026-12-24
- Hotfix: one failed fetch can no longer blank the app at boot — loaders soft-fail individually

## v0.6.19 — 2026-12-24
- Browser-driven connectors, wave 1: Printables (Prusa) + MakerWorld (Bambu Lab)
- Paste the session cookie; deletion drives a headless browser and verifies the site’s own success marker

## v0.6.18 — 2026-12-24
- Default port is now 4040 — “404 twice: not found, twice”

## v0.6.17 — 2026-12-24
- Coverage audit: every registered route and sidebar view is measured as covered — gaps fail the run

## v0.6.16 — 2026-12-24
- Footprint exposures now require evidence: a hit counts only when the page itself carries your identity
- Only a complete scan may mark rows removed; partial scans say so and name the failures

## v0.6.15 — 2026-12-24
- The Footprint address became a real scan leg with its own chip (exact-match only)
- HIBP + EmailRep signup links on the identity card, both verified before linking

## v0.6.14 — 2026-12-24
- Browser-launch crashes report the launch reason instead of a raw error

## v0.6.13 — 2026-12-24
- Footprint exposures carry a chip for the identity element they matched (email, name, phone, handle)

## v0.6.12 — 2026-12-24
- Broker-watch live preview: watch an automated opt-out run step by step, in plain English
- Every panel ends on “the final submit is always your click”

## v0.6.11 — 2026-12-24
- Wave-2 research: PlayVids graduates to a verified card; Stripchat/BongaCams stay leads-only until verified

## v0.6.10 — 2026-12-24
- Adults catalog: PlayVids added as the 15th entry with a deliberately conservative card

## v0.6.9 — 2026-12-24
- Adults catalog growth: Imgur, Flickr, DeviantArt + XNXX — 14 sites, facts and playbooks only; no new auto-submits

## v0.6.8 — 2026-12-24
- Theme-matched scrollbars across every scroll region
- Roadmap integrity: two open requests that had silently dropped from the card are back

## v0.6.7 — 2026-12-23
- Navigation customization: show/hide any sidebar page per machine (Home + Settings stay locked)
- The choice lives in this browser only — never in the database, backups or exports

## v0.6.6 — 2026-12-23
- Adults watch & prefill: a visible in-app window opens the site’s removal page, pre-filled with your identity
- It never submits and never touches a captcha — the irreversible final click stays human

## v0.6.5 — 2026-12-23
- Broker watch & submit for all: every broker row can open a visible window with autofill
- Rows that can’t be automated say why: email-only, state portal, captcha wall, no public form

## v0.6.4 — 2026-12-23
- Hardening: 31 new route checks + a headless render walk (it caught a real crash on day one)
- Home dashboard: eight clickable status tiles — scans, cases, autostart, backup, update, consent, opt-outs

## v0.6.3 — 2026-12-23
- Outbound requests carry the browser identity you pick in Settings
- Backup/export formats renamed to .lethean/.letheanz; every old-name short form is gone

## v0.6.2 — 2026-12-23
- Branding defect fixed: missed old-name short forms (User-Agent, Run key, keyring, filenames) all say Lethean now

## v0.6.1 — 2026-12-23
- Broker catalog grows 696 → 1,287: consumer brokers + 568 California-registered firms behind a switch
- 749 entries carry a per-broker privacy email
- New California tab in Data Hygiene with the DROP workflow in our own words

## v0.6.0 — 2026-12-22
- Rebrand: Lethean (LEE-thee-an, from Lethe, the river of forgetting). Zero feature change.

## v0.5.0 — 2026-12-22
- Milestone: the big feature batch is complete
- Adults-only connectors: gated page, removal catalog, NCII suite, case tracking
- Templates page: 8 send-yourself letters
- Profile onboarding: first-run wizard + hard gate; auto-run on OS login (all three OSes)
- Employment-verification list; backups never carry machine-local consent/identity/autostart settings

## v0.4.43 — 2026-12-22
- Employment verification & background-check tab: Equifax The Work Number, First Advantage, HireRight, Checkr, Sterling + FCRA notes
- Backups no longer carry machine-local settings — a restored machine starts un-consented

## v0.4.42 — 2026-12-22
- Auto-run on OS login: one honest card, one button (Linux/macOS/Windows)
- Every artifact is a plain inspectable file in your home folder

## v0.4.41 — 2026-12-22
- First-run wizard on a pristine database + a bigger, labelled profile widget
- Every data API refuses until a profile exists

## v0.4.40 — 2026-12-22
- Templates page: 8 editable letters — DMCA, NCII, cease & desist, DSAR, deletion, opt-out, removal, deindex
- Pick, fill, live preview, copy/download — you send them; nothing is auto-sent

## v0.4.39 — 2026-12-22
- Adults page organized into tabs (exposure · catalog · cases · NCII); the tab choice persists in localStorage only

## v0.4.38 — 2026-12-22
- Adults-only connectors: per-profile toggle; while off, the nav entry hides and every adults endpoint refuses

## v0.4.37 — 2026-12-22
- Planning decisions recorded — no functional change

## v0.4.36 — 2026-12-22
- Planning decisions recorded — no functional change

## v0.4.35 — 2026-12-22
- Planning decisions recorded — no functional change

## v0.4.34 — 2026-12-22
- Browser-identity picker in Settings (7 presets + custom); client hints always match the choice
- The card states the honest limits: a User-Agent is one signal among many

## v0.4.33 — 2026-12-22
- The Automations subtitle now says what the scheduler always did: rules run for the profile’s own accounts

## v0.4.32 — 2026-12-21
- Search Engines gets its own Data page — engine checkboxes, extra terms, scan, results, two-click queue removal

## v0.4.31 — 2026-12-21
- Wayback sweep: ask the Wayback Machine per URL or in batches of 25 (cached an hour)
- archive.today opens in your browser — it blocks datacenter IPs

## v0.4.30 — 2026-12-21
- CLI: python lethean.py wraps the same API the UI uses (--json everywhere)
- Auto-update check: one optional outbound call to GitHub Releases; honest “couldn’t check” failures

## v0.4.29 — 2026-12-21
- Reverse Image Search page: search any stored image or your own file at four engines
- The file only leaves this machine when you send it to an engine you clicked

## v0.4.28 — 2026-12-21
- Reverse image search stage 2: “Search in app” opens a real browser; you solve any CAPTCHA by hand
- Results are shown once, never stored

## v0.4.27 — 2026-12-21
- Public-IP exposure: a confirm-gated Shodan lookup of what its scanners have seen (shown once, never stored)
- Network page diffs the last two scans: new/gone MACs, IP changes

## v0.4.26 — 2026-12-21
- Username enumeration: every handle answers “where else does this exist?” across eight platforms

## v0.4.25 — 2026-12-21
- Mojeek returns via the watch browser — its bot wall gets a human click; plain scans stay headless

## v0.4.24 — 2026-12-21
- Footprint expansion: DuckDuckGo + Bing and three operator sweeps (paste sites, cloud buckets, leaked docs)
- Optional EmailRep check; operator hits carry their own source chips

## v0.4.23 — 2026-12-20
- Consent-first system inspection: two master switches (device, network), both OFF by default
- While off, the server refuses every probing endpoint — no OS probe can happen from a stale tab

## v0.4.22 — 2026-12-20
- “Your Device” page: interfaces, DNS, gateways, Wi-Fi, firewall, listening ports — all gathered locally
- Zero external calls from that page

## v0.4.21 — 2026-12-20
- “This device” card: the machine gathered locally — interfaces, DNS, Wi-Fi, IPv6, firewall, ports with process names
- One-shot privilege elevation, done honestly (the app itself never runs elevated)
- Gateway-MAC change alarm, private-MAC chips, opt-in public-egress check

## v0.4.20 — 2026-12-20
- Regional brokers: per-profile Region selector (US/EU/both) — EU profiles see 24 verified EU brokers + the global ten
- GDPR mailto flows prefer your real address over the guess

## v0.4.19 — 2026-12-19
- Subnet dropdown scoped to real local networks, refreshing after network switches
- Archived-scan deletion is type-to-confirm; the About card states 100% local, 0% cloud

## v0.4.18 — 2026-12-19
- Network archive management: delete individual scans or all
- Per-connector Logs tab with a copy-for-bug-report action
- Fixed: some archives were saved under filenames the app couldn’t match — canonical now, with a startup migration

## v0.4.17 — 2026-12-19
- Fixed: scheduled re-scans fired every cycle instead of at the configured interval

## v0.4.16 — 2026-12-19
- Streaming scans survive slow networks — keep-alive frames + no proxy buffering

## v0.4.15 — 2026-12-19
- Adaptive rate-limit backoff: a refused batch cools down per platform and retries

## v0.4.14 — 2026-12-19
- Dry-run jobs: the exact same matching, reporting what WOULD happen without touching anything

## v0.4.13 — 2026-12-19
- Fixed: the network sweep passed address objects into ping — quiet devices were missed

## v0.4.12 — 2026-12-18
- Logs tab in Settings: live tail, recent job logs, data-folder path, full-log download

## v0.4.11 — 2026-12-18
- No more silent network-probe failures — warnings are recorded instead of vanishing

## v0.4.10 — 2026-12-18
- One timestamp format everywhere (ISO-UTC); legacy values normalized on next start

## v0.4.9 — 2026-12-18
- Security: the UI translator escapes interpolated values by default — last unescaped path closed

## v0.4.8 — 2026-12-18
- Bounded job queue (max 4 concurrent) with an honest “queued” badge + pre-start cancellation

## v0.4.7 — 2026-12-18
- Faster Accounts status loads — parallel checks, ~12x under simulated heavy load

## v0.4.6 — 2026-12-18
- Single-instance guard: a second copy refuses to launch instead of corrupting the shared database

## v0.4.5 — 2026-12-18
- Database layer speedup: shared connection + batched writes
- Fixed: backup-restore and wipe-everything repaired after three latent bugs

## v0.4.4 — 2026-12-18
- Encrypted-mode speedup: cleanup commits per batch — ~10x faster on 1,000-item cleanups

## v0.4.3 — 2026-12-17
- Hotfix: white page repaired (a trailing comment swallowed a closing brace); a balance guard now blocks that class for good

## v0.4.2 — 2026-12-17
- Archive-before-delete: with “keep a private copy” on, the archive is written BEFORE any deletion starts
- Media streams capped at 200 MB per file

## v0.4.1 — 2026-12-17
- Startup recovery: jobs left “running” by a crash are marked “interrupted” on next start

## v0.4.0 — 2026-12-17
- Job cancellation: running jobs stop between items, keep what was processed, show “cancelled”

## v0.3.2 — 2026-12-17
- Dependencies: requirements.txt splits required from optional, with graceful-fallback notes
- Honest crypto threat-model docs; ML-KEM-768 known-answer vectors grown 5 → 100 (100/100)

## v0.3.1 — 2026-12-17
- Crash hygiene: stale unsealed work copies are securely wiped; shutdown hooks seal + wipe plaintext

## v0.3.0 — 2026-12-17
- Security sweep: CSRF origin checks, stored-XSS + SSRF/DNS-rebinding fixes, loopback-only hardening
- Always-on encryption: the database is sealed at rest under a machine key; credentials AES-256-GCM inside
- A passphrase recovery copy survives a lost key file
- Per-profile offline export + two-step permanent delete

## v0.2.0 — 2026-12-16
- Seven languages
- Ten themes + high-contrast mode
- Time & timezone settings
- Reverse image search on stored media
- Post-quantum database encryption with encrypted backup/restore and nuke

## v0.1.0 — initial build
- 51 platform connectors with scan-then-delete cleanup and a local archive
- 667-broker opt-out catalog
- Footprint checks (breaches, avatars, search engines) + Data Hygiene playbooks
- LAN network scanner with OUI vendor lookup
- Automations, multiple profiles, quick-start docs
