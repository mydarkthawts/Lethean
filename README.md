# Lethean

**v1.0.0** — local-first privacy cleanup suite. No subscriptions, no cloud, no telemetry.

> **Beta software — read this first.** Lethean is not perfect, and it will not behave
> perfectly. You will run into issues; some of them will be obvious. The tool is being
> actively built out, optimized, and cleaned up, and fixes land continuously as they are
> found — v1.0.0 means “first public release,” not “finished.” Bug reports and fixes are
> welcome, and this project will take as many as it can.

![Lethean demo](docs/screenshots/demo.webp)

*The full tour in ~30 seconds: the live dashboard → a connected account's stored content →
the Public Footprint exposure table → the broker opt-out catalog → data-hygiene checklists →
the built-in Network scanner → Settings (privacy consent, themes, languages).*

**What this does.** Lethean is a local-first privacy tool for mass-deleting your social
media. It connects to 54 services — X/Twitter, Facebook (including Pages and Messenger),
Instagram, LinkedIn, Slack, Discord, Reddit, Bluesky, Mastodon, GitHub, YouTube, TikTok,
Telegram, WhatsApp, Snapchat, Gmail / Outlook / Proton Mail, ChatGPT, Claude, Grok,
Perplexity and more — using logged-in browser sessions and each platform's own web APIs, so
you rarely have to hunt for API tokens. Everything it scans is stored in a local SQLite
database where you preview it, filter by keywords / dates / content types, then delete — or
edit in place — with one click. Beyond the core loop it tracks your **public footprint**
(breach databases, Gravatar, GitHub, search engines), works through a **1,287-broker opt-out
catalog** (650 consumer-first entries, 568 California-registered firms behind a
registry switch, and 69 credit/screening/employment entries that live under Data Hygiene)
with inbox confirmation checking, and runs **data-hygiene playbooks**: credit
freezes, credential-exposure cleanup and web-archive takedowns. It also includes a built-in
**network scanner** — sweep your local subnet, identify every client by MAC (IEEE OUI vendor
lookup + device guess), track first/last-seen over time, and archive timestamped snapshots.
Round it out with an opt-in **adults-content toolkit** (gated behind a Settings toggle),
**8 send-yourself letter templates**, a **terminal CLI**, **auto-run on OS login**, and one
optional outbound request — the disableable update check documented in Privacy notes.
No subscription and no third-party servers in the content loop — the database, credentials
and archives all live on your own disk.

**Prerequisites:** Python 3.11+ (actively tested on 3.13 and 3.15) on Linux, macOS or Windows.

```bash
$ pip install -r requirements.txt     # fastapi uvicorn httpx pydantic playwright telethon keyring (scapy & friends optional)
$ python run.py
  Lethean is running:  http://127.0.0.1:4040
```

Open that URL. Everything (database, credentials, archives) lives in `./lethean-data/` on your disk.

**One data dir = one instance.** A second `python run.py` against the same folder
refuses to start with a clear message (the decrypted database work copy has one
fixed name per directory, so two instances would overwrite each other's data).
Stop the first, or run the second against its own folder:
`LTHEAN_DATA_DIR=/some/other/dir python run.py`. Multiple **profiles** are
unaffected — they all live inside the one running instance. The guard is an
OS-level lock that releases automatically even after a crash or power loss.

## Why this exists


A lot of people are profiting off privacy efforts these days — charging a ridiculous amount of
money for them, and locking additional platforms and data brokers behind subscription tiers. I
disapprove of that business model, so I decided to make my own.

I've always appreciated privacy-first platforms and approaches: [Proton AG](https://proton.me)'s initiative,
[Tuta](https://tuta.com)'s work, and all the other wonderful platforms standing up for privacy.
What I wanted was something I could run locally that achieves it all — without relying on
subscriptions, tiers, or any other blockers.

So: this runs 100% local on your system. No data is sent anywhere except to the supported
platforms described in the app, and you control your data and what goes in — no one else's. I
do not sell, market, or even attempt telemetry, because that goes against my core philosophy.

## Screenshots


*Home — the live dashboard: stat cards across all platforms (items stored / still present / removed, accounts connected, broker opt-outs, footprint exposures, archive bundles), recent jobs and removals, and a 30-day cleanup chart. Every card jumps to its section.*
![Home](docs/screenshots/home.png)

*Stored content for a connected account (Search Engines shown): every result page found for your identity terms — type, date, full text and the original URL — with PRESENT/REMOVED status. The Logs tab tails this connector's job console in place.*
![Stored content](docs/screenshots/account-searchengines.png)

*Cleanup — the whole page is locked in place: filters, Preview and the Delete / keep-local-archive controls live in the sticky header, so nothing scrolls out of reach. Only the results list scrolls inside its own frame; the Content tab's table works the same way.*
![Cleanup](docs/screenshots/account-cleanup.png)

*Accounts — the connector grid with its filter chips (All, Connected, and one per category).
The Accounts badge counts the 53 account connectors; Search Engines is a tool page under Data,
not an account — 54 platforms in total.*
![Accounts tabs](docs/screenshots/accounts-tabs.png)

*Reverse image search — a first-class page under **Data** in the sidebar (v0.4.29): every image Lethean has stored (any platform, any status — present, removed or archived) plus **your own image file** picked from this computer. Stored items also carry a 🔍 button in the Cleanup preview rows and on the Content tab. Each image fans out to TinEye (direct URL results), Google Lens, Bing Visual Search and Yandex Images. Upload-based engines get the image copied to your clipboard first (fetched through a local proxy, so no CORS); if the browser can't copy that image type it's downloaded for drag & drop instead. Since v0.4.28 each engine also offers “Search in app”: a real browser window opens for any CAPTCHA and the parsed results appear right in the modal. TinEye is honestly disabled for local files — it indexes by public URL only. Every search starts with your click; nothing is ever scanned or sent automatically.*
![Reverse image search page](docs/screenshots/revimg-page.png)
![Reverse image search](docs/screenshots/reverse-search.png)

*Automations — Disappearing Mode rules per platform: keep-only-N-days windows, optional local archiving, and “run enabled now”. Connected platforms get a green dot; unconnected rows are greyed out with an inline connect shortcut. Save / run / archive-all live in the pinned header.*
![Automations](docs/screenshots/automations.png)

*Public Footprint — your identity plus every place it shows up on the open web (breach DBs, Gravatar, GitHub, search engines), with first-seen / last-seen tracking so you can watch exposure shrink.*
![Footprint](docs/screenshots/footprint.png)

*Network — built-in LAN scanner: ARP sweep of your subnet with IEEE OUI vendor lookup and device guesses, MAC-keyed first/last-seen tracking (the “new” badge marks devices first seen in the latest scan), clickable rows with a details panel (your own label + note), optional scheduling and timestamped JSON archives, and a “What changed?” toggle that diffs the last two archived scans — new MACs, gone MACs, IP changes. The summary strip on top links to the consent-gated Your Device page.*
![Network](docs/screenshots/network.png)

*Your Device — the machine's full local picture on its own page: interfaces, gateways, DNS servers, Wi-Fi, firewall and listening ports with LAN-visible flags, plus the opt-in public-IP exposure checks. Gathered locally only — nothing cached, nothing sent — and off until you enable it in Privacy & consent.*
![Your Device](docs/screenshots/device.png)

*Settings — the Privacy & consent tab first (the two feature switches, off by default), then ten themes (five dark, five light) plus a high-contrast accessibility overlay, 12/24-hour clocks with local or chosen timezone display, seven interface languages (Spanish, German, French, Portuguese, Japanese, Italian, Polish — default US English), per-area toast notification toggles, in-app Logs, and Data & storage: export everything into one portable .lethean backup (optional passphrase), import / restore to move machines, and nuke-and-start-fresh. The ☀️/🌙 button next to the logo flips between your last-used dark and light theme.*
![Settings](docs/screenshots/settings.png)

*Privacy & consent — the two switches that gate all OS-level probing: Your Device (local inspection) and Network Scan (LAN probing). Both off by default; the locked pages explain what each feature does and jump straight here. Consent is per-machine and never travels with backups.*
![Privacy & consent](docs/screenshots/settings-privacy.png)

*Data Brokers — 1,287-broker catalog (consumer-first, with a CCPA-registry switch for the 568 California-registered firms); the ⭐ Top-priority tab lists the opt-outs that cascade to many smaller sites, with per-broker status tracking and inbox confirmation checking.*
![Brokers](docs/screenshots/brokers-priority.png)

*Data Hygiene → Credit freezes — credit freezes, 7-year fraud alerts and the FCRA prescreen opt-out at every major and minor bureau, with per-bureau submission status tracking. The Request-your-file tab covers the ~50 consumer reporting agencies where you can request a copy of your file.*
![Credit](docs/screenshots/hygiene-credit.png)

*Data Hygiene → Credential Exposure — check your email on ten breach-lookup services; the blue buttons open pre-filled removal emails with the exact wording each service expects.*
![Exposure](docs/screenshots/hygiene-exposure.png)

*Data Hygiene → Web Archives — live archive.org capture count for a domain you own, generated verify.txt / robots.txt / .htaccess snippets (one-click copy) and pre-filled DMCA takedown emails.*
![Archives](docs/screenshots/hygiene-archives.png)

*Data Hygiene → Phone lookup — which of the ~15 reverse phone-lookup sites list your
number: each confirmed hit with its listing link, its opt-out URL from the broker catalog
and a jump to the shared Data Brokers tracker.*
![Phone lookup](docs/screenshots/hygiene-phone-lookup.png)

*Templates — the letter workspace: pick one of 8 starting-point documents, fill the
fields, watch the live preview update, then copy or download it. Lethean never sends
anything for you.*
![Templates](docs/screenshots/templates.png)

*Adults — the gated Adults page: exposure detection, the 16-site removal catalog with its
honest automation tiers, the NCII takedown suite and case tracking.*
![Adults](docs/screenshots/adults-page.png)

*Settings → Appearance — the theme cards and the high-contrast overlay, with the Language
section beneath: interface language (default US English), remembered on this machine.*
![Language](docs/screenshots/settings-language.png)

**Platforms (54):** X/Twitter · Facebook · **Facebook Pages/Business** · **Facebook Messenger** · Instagram ·
Threads · LinkedIn · Slack · Discord · Reddit · Bluesky · Mastodon (any instance) · GitHub · GitLab · YouTube ·
Vimeo · TikTok · Telegram · Stack Exchange · Disqus · Medium · Pinterest · Tumblr · WordPress.com · Quora · Printables · MakerWorld · Amazon ·
Hacker News · Notion · Twitch · **Microsoft Teams** · **Spotify** · **Strava** · **Flickr** · **Imgur** ·
**MyAnimeList** · **SoundCloud** · **DeviantArt** · **WhatsApp** · **Snapchat** · **Steam** · **Yelp** ·
**Nextdoor** · **TripAdvisor** · **Gyazo** · **Search Engines** (Google/Bing/DuckDuckGo/AOL removal) ·
Gmail · Outlook/Microsoft 365 · Proton Mail · **ChatGPT** · **Claude** · **Grok** · **Perplexity**
Add more by copying one of the files in `lethean/platforms/` — see "Adding a platform" below.

---

## Design


The core loop, implemented in miniature:

1. **Scan** — `POST /api/{p}/scan` walks the platform and stores everything it finds
   locally (SQLite). Items are identified by `(platform, account, kind, remote_id)`, so
   re-scans are cheap and stats are instant.
2. **Judge** — filters (OR-matched keywords, date range, content type) run against the
   stored items; timeline scans stop early once they go older than your `since` bound.
3. **Delete or Edit** — a job thread deletes the matched items through the connector's
   delete call, or (where supported) overwrites them in place with your replacement text,
   and records each outcome (`PRESENT → DELETED` / `PRESENT → EDITED`; failures stay
   `PRESENT`). Per-connector `delete_delay` / `batch_size` paces requests; Discord/X back off on 429.
4. **Archive (optional)** — when enabled, deleted items are written to a local JSON +
   HTML copy *before* they're gone (the bundle is on disk before the first deletion,
   and a failed archive aborts the job rather than deleting without your copy). Item
   media attachments are downloaded into the bundle's `media/` folder (streamed, with
   a 200 MB per-file cap), and an optional passphrase seals the JSON with AES-256-GCM.

On top of that:

* **Disappearing Mode** — a scheduler thread re-runs enabled rules at most once per 24 h
  while the server runs ("keep last N days" retention).
* **Stats** — items on file / present / deleted, by type, plus a 30-day deletion chart.
* **Browser login capture** (bundled `playwright` — the Chromium engine downloads automatically at first start) — for X/Twitter, a real Chromium window
  opens for you to log in once and the cookies are captured automatically — no DevTools
  digging. For twelve cookie-auth connectors (the three 3D-printing/makers & commerce flows
  plus ChatGPT, Claude, Grok, Perplexity, TikTok, Quora, Medium, Disqus and Hacker News)
  a **Hand off** button opens the same kind of visible window mid-flow: you pass the
  captcha / login / 2FA with your own hand — the control is never circumvented — and
  Lethean harvests the session so the automated flow continues. In-app capture for the
  remaining session-auth connectors is on the roadmap.
* **Public Footprint** — scan your name / email / phone / handles against breach
  databases (HIBP, with a free API key), Gravatar, GitHub, an optional EmailRep
  reputation check (free API key) and live web search on two engines
  (DuckDuckGo + Bing), including targeted operator sweeps for paste-site leaks,
  forgotten public cloud buckets and leaked documents. Since v0.4.25 the web-search leg can
  also run through **Mojeek in a real watch-browser window** (bundled `playwright` —
  engine auto-installs at first start) so any CAPTCHA is solved by hand — the same pattern as the brokers' watch mode.
  Since v0.4.26 each handle additionally runs a **username enumeration** across GitHub,
  GitLab, Docker Hub, Mastodon, Keybase, Hacker News, Twitch and Telegram. Hits are
  stored with first/last-seen timestamps; re-scans flip vanished hits to `removed`, so
  you can watch exposure shrink. Optional daily re-scan while the app is open.
* **Search-engine removal** — scan Google, Bing, DuckDuckGo and AOL (Yahoo) for your
  name/email/phone/handles and store every result page that mentions you. Deletion:
  Bing/DuckDuckGo/Ecosia/Yandex results go out as one **IndexNow** notification to
  `api.indexnow.org` (DDG mirrors Bing's index, so it drops too); Google and AOL results
  are queued into local batch files for the engines' official removal forms (no public
  API exists). Optional Custom Search JSON API key makes Google scans reliable on VPNs.
* **Network scanner** — on-demand or scheduled ARP sweep of your LAN: every client listed
  with IP, MAC, vendor (bundled public-domain IEEE OUI database, refreshable from the page)
  and a best-guess device type. Devices are keyed by MAC with first-seen / last-seen /
  seen-count so new or vanished hosts stand out; rows expand to full details where you can
  give a device your own label + note (shown next to its IP in the table); scans can be
  archived as timestamped JSON. New MACs raise a toast naming them plus a sidebar badge,
  whether the scan was manual or scheduled. Two backends: scapy (true ARP + mDNS hostnames)
  with an automatic zero-dependency fallback (parallel ping + OS ARP table) for machines
  without raw sockets — Windows, Linux and macOS work out of the box, BSD via the stdlib path.
* **Data broker removal** — a catalog of 1,287 brokers (people-search sites,
  advertising/data brokers, public-records aggregators): 650 consumer-first by default,
  plus the 568 California-registered marketing & data firms from the CPPA data-broker
  registry behind a switch, plus 69 credit/screening/employment entries that live under
  Data Hygiene; a US-region profile sees 626 consumer-first because the 24 EU-only
  brokers surface for EU/global profiles (the table shows the hidden slice as a chip).
  Three methods: **auto**
  (plain HTML opt-out form we POST with httpx), **browser** (opened in a real
  Chromium via Playwright and filled in — reCAPTCHA v2/v3, hCaptcha, Cloudflare
  Turnstile/managed challenges and AWS WAF are solved in-house: click the widget,
  poll for the token, no third-party solver service), and **manual** (working deep
  link + one-click status tracking). Confirmations are
  detected by polling the mailboxes you already connected (Gmail/Outlook/Proton).
  A ⭐ **top-priority** tab lists the starred removals that cascade to many smaller
  sites. The browser method’s Chromium engine installs automatically at first start (logged in Settings → Logs).
* **Data hygiene** — the four-step identity workflow in one view:
  * **Credit & Reports** — credit freezes, 7-year fraud alerts and the FCRA
    prescreen opt-out at Equifax/Experian/TransUnion plus the minor bureaus
    (Chex, Innovis, LexisNexis, MicroBilt, NCTUE), each with phone + mail fallbacks;
    and all ~50 consumer reporting agencies (employment/rental/insurance screening)
    where you can request a copy of your file. Same status tracking as brokers.
  * **Employment & background checks** — the companies employers actually use to verify
    income and employment (Equifax The Work Number including its free Employment Data
    Freeze, First Advantage, HireRight, Checkr, Sterling) with their freeze/opt-out
    levers, per-profile status tracking and FCRA-rights notes.
  * **Credential exposure** — your email is searchable on ten breach-lookup
    services (HIBP, DeHashed, LeakCheck, IntelX, …). One click opens each service's
    search for your address; the others open your mail client with the exact removal
    wording pre-filled. With a free HIBP API key you get a live breach check and
    one-click opt-out through their API.
  * **Web archives** — takedown kit for domains you own: live archive.org capture
    count via the CDX API, generated `verify.txt` / robots.txt / noarchive / .htaccess
    snippets (copy buttons), and pre-filled DMCA emails to archive.org and Archive.Today.
* **Local archive browser** — every bundle is listed in the UI with JSON/HTML download.
* **Deep content types** — beyond posts, several connectors reach the stuff that
  actually leaks PII: X likes + DMs, Facebook comments you left, LinkedIn DMs +
  follows, Bluesky replies + likes, Mastodon favourites, GitHub stars/gists/follows,
  YouTube comments, Reddit comments, TikTok/Telegram/Slack/Discord messages, AI-chat
  histories. The Type filter on each platform page lists what it covers.
* **Edit instead of delete** — where the Action switch offers it, matched items are
  overwritten in place with your replacement text instead of being removed, so archive
  bots that already copied your profile scrape the placeholder on their next pass while
  threads, replies and karma stay intact. The same filters apply; a run skips items that
  already carry the replacement text (no wasted API calls), and kinds without a body of
  their own (likes, follows, retweets…) fall back to delete with a note in the job log.
  Supported today: Reddit (posts + comments), X/Twitter (text tweets — not retweets or
  media posts), Mastodon (statuses), GitHub (issues/PRs — title *and* body), Stack
  Exchange (questions/answers/comments — re-authorize to pick up the new edit scopes),
  Discord, Telegram, Slack (Slack only allows edits within ~1 h of posting), Facebook
  and Threads (posts + comments), Facebook Pages (posts as the Page) and Steam (profile
  fields + store reviews). Bluesky has no in-place edit API (edit = delete +
  repost with a new URL), so it stays delete-only for now; email and the AI-chat
  connectors are delete-only by nature.
* **Reverse phone-lookup checking** — an opt-in checkbox on the Footprint identity form
  (off by default, with the tradeoff stated in plain language: querying is itself an event
  those sites can log) checks ~15 phone-lookup sites for your number. A hit only counts as
  confirmed when the page carries your number's own digits — never generic words — and
  confirmed listings land as Footprint rows plus a **Phone lookup** tab in Data Hygiene:
  each hit carries its listing link, the site's opt-out URL from the broker catalog and a
  jump to the shared Data Brokers tracker.
* **Templates** — 8 send-yourself letters (DMCA takedown, NCII takedown, cease & desist,
  GDPR/CCPA DSAR, account & data deletion, broker opt-out, platform content removal,
  search-engine deindex): pick → fill → live preview → copy / download → **you** send it.
  The app has no mail API, posts nothing and schedules nothing; every letter carries its
  "starting point, not legal advice" footer (the cease & desist footer is deliberately
  heavier).
* **Adults-content toolkit** — a gated page (enable it with a Settings toggle, then it is
  per-profile): exposure detection, a 16-site removal catalog with honest automation tiers
  (connector-backed own-content sweeps, watch-browser pre-fill where the final submit is
  always your click, manual playbooks as the standing fallback), an NCII takedown suite
  and case tracking. No adult platform exposes a public deletion API — the tiers reflect
  that fact of the landscape, not a design choice.
* **Auto-run on OS login** — Settings → Startup: one button, all three OSes (Linux XDG
  autostart or a systemd user unit, macOS LaunchAgent, Windows Task Scheduler / Run key).
  Choose "start quietly" or "also open the browser tab"; enabling never starts a second
  server (the instance lock), passphrase-locked databases start locked, and the setting is
  machine-local — it never rides backups.
* **Terminal CLI** — `python -m lethean` wraps the same JSON API the UI uses (platforms,
  status, scan, items, delete with type-to-confirm, jobs, history, brokers, broker-submit,
  network — the consent gate still applies — export, update, serve). `--json` everywhere;
  when the server isn't running it fails honestly with the start instructions.
* **Auto-update check** — the one optional outbound request: an unauthenticated version
  probe to GitHub Releases (Settings → About). On by default at startup, switchable to
  daily / weekly / manual, machine-local, never rides backups, carries nothing of yours —
  documented honestly in Privacy notes.

**Multiple profiles.** Run as many identities as you want — yourself plus family or
other accounts — from one app. Each profile (the switcher under the logo, ⚙ to manage)
has its own logins, scanned items, cleanup history and Disappearing Mode rules, so a
"Mom" profile never sees your X account and vice-versa. Unlimited by design; there is
no cap. Footprint + data-broker state are shared across profiles for now.

On a brand-new database the app waits for you: a first-run wizard walks you through
creating your first profile (and offers to delete the empty pre-seeded "Default" as
its last step), and no data API answers until a profile exists — why expose what you
aren't using. Existing installs are never gated.

![First-run wizard](docs/screenshots/first-run-wizard.png)

**Deliberate simplifications** (personal-use scale): no local ML filter, no mobile
app. (The database IS encrypted at rest — always-on Tier-1 machine key plus an
optional Tier-2 passphrase; see the security notes and the encryption entry below.)
The connector interface is small enough that each missing feature is a self-contained
addition.

## Connecting your accounts — what the app automates, and the setup that remains

Everything you paste is vault-encrypted (AES-256-GCM) inside the local database — never
plaintext, even in a decrypted DB dump. And a good deal of the credential-hunting is
already handled in-app:

* **X/Twitter** — the auto-capture button opens a real login window; the cookies are
  captured for you (bundled `playwright`).
* **One-click OAuth** — Reddit (in-app flow), Twitch, Spotify, Strava, SoundCloud,
  DeviantArt, Flickr and Microsoft Teams (device login) need an app id at most, then an
  **Authorize** button; Stack Exchange finishes with an in-app Authorize too.
* **Hand off** — twelve cookie-auth connectors offer a visible-browser Hand off button:
  you log in with your own hand (captcha / 2FA included — never circumvented), Lethean
  harvests the session and the automated flow continues.
* **Auto-detection** — Steam reads your SteamID out of the cookie, Snapchat mines your
  UUID from the token, Facebook Pages lists the Pages your account manages, Threads reuses
  the Facebook connector's token when its scopes already cover it, and IndexNow generates
  its own key.

What remains is the platforms' own gatekeeping — free developer portals — plus a one-time
DevTools copy for the eight session-auth connectors without handoff yet (LinkedIn,
WhatsApp, Snapchat, Steam, Yelp, Nextdoor, TripAdvisor, Gyazo); in-app capture for those is
on the roadmap. No subscription and no third-party server appears anywhere in the table:

| Platform | What you paste | How to get it |
|---|---|---|
| **X/Twitter** | `auth_token` + `ct0` cookies | DevTools → Application → Cookies on x.com, or the auto-capture button (needs `playwright` — bundled). Deletes your posts/reposts, **un-likes your likes**, and deletes **DMs** (per-message) — all off the same session cookie, no API subscription |
| **Facebook** | user access token (+ app id/secret) | One-time: create a free app at developers.facebook.com → OAuth dialog with `user_posts` scope → copy the token. With app id+secret pasted too, short-lived tokens auto-upgrade to 60-day ones. Deletes your timeline posts **and every comment you left on other people's posts** (`/me/feed` + `/me/comments`; same `user_posts` permission) |
| **Instagram** | user access token (+ app id/secret) | Same Meta app family, but scopes `instagram_basic,pages_show_list`. Your IG account must be Creator/Business (free in-app switch) and linked to a Facebook Page — Connect walks `/me/accounts` to find the linked account automatically. Deletes your published posts/reels/carousels (the only Meta API path that can delete). Comments you left elsewhere aren't exposed by the current Graph API |
| **LinkedIn** | `li_at` + `JSESSIONID` cookies | Log in to linkedin.com, DevTools → Application → Cookies. Uses the same internal Voyager API the logged-in web app uses; re-paste every few weeks when the cookie expires. Deletes your posts, **DMs** (via the Dash messenger GraphQL queries the web inbox uses — deletion is conversation-granular: removing any message in a thread removes the whole thread) and **follows** |
| **Slack** | `xoxp-...` user token | api.slack.com/apps → create app → user scopes `channels:history groups:history im:history mpim:history chat:write users:read` → Install → copy User Token. Free, official API |
| **Discord** | bot/user token | developer.discord.com (see existing connector) |
| **Reddit** | client id/secret + OAuth | in-app flow (existing) |
| **Bluesky / Mastodon / GitHub** | app password / access token / PAT | Official free APIs. Bluesky: posts, media, **replies**, **likes**. Mastodon: posts, reblogs, **favourites**. GitHub: issues/PRs you opened, **stars**, **gists**, **follows** |
| **Gmail** | email + password/app password | Plain IMAP (`imap.gmail.com:993`). With 2-step verification on, make an app password at Google Account → Security → App passwords. Deletion = flag + expunge (immediate, not just Trash) |
| **Outlook / M365** | email + password/app password | Plain IMAP (`outlook.office365.com:993`). If "passwords alone aren't enough" is on, use an app password from the Microsoft account's Advanced sign-in options |
| **Proton Mail** | email + account password | Talks to Proton's own web API with a full SRP zero-knowledge login (the password is verified, never transmitted). No Bridge/IMAP needed — that matters because as of 2026 Proton's IMAP requires a paid plan. TOTP-2FA accounts: disable 2FA once or log in via the web first |
| **Threads** | user access token (or reuse Facebook's) | Same OAuth flow as Facebook but with scope=`user_posts,threads_basic,threads_delete`. If your Facebook token already has those scopes, leave the Threads field blank — it reuses the Facebook connector's token. Deletes your top-level posts **and the replies you've posted on other people's threads** (`/me/threads` + `/me/replies`). Official free API; delete rate limit 100/day (shared) |
| **YouTube** | free API key | console.cloud.google.com → enable *YouTube Data API v3* → Credentials → API key (no OAuth consent screen). Deletes your uploads **and every comment you've ever posted on any channel** — the big privacy win. Likes/subscriptions need an OAuth token; not covered yet |
| **TikTok** | full `cookie` header (one paste) | Log in to tiktok.com, DevTools → Network → any request to www.tiktok.com → Request Headers → copy the entire `cookie` value. No API key, no OAuth — drives TikTok Studio's own web endpoints (plain cookie auth, no X-Bogus/msToken needed). Deletes your posts public **and private** (crawls both sort directions — descending silently omits private ones). Deleted posts are restorable 30 days from Activity centre. Paced at 1 delete/2s: ~24/sec trips Akamai and locks tiktok.com for up to an hour |
| **Telegram** | api_id + api_hash + phone | `pip install telethon` first. my.telegram.org → API developers for the id/hash; the first Connect also needs the 5-digit code Telegram texts you. The session then lives in `lethean-data/telegram.session`. Deletes your sent messages across all chats/groups/channels (server-side date filtering) |
| **Stack Exchange** | app client id + API key | stackexchange.com → Apps (OAuth, free) shows both. Paste both, Connect, then Authorize. The key is required whenever the token is used (SE rejects token-without-key) and raises the quota 300→10k/day. Multi-site via the comma-separated `sites` field |
| **Disqus** | username + public API key + forum slugs (+ session cookie) | Your Disqus handle; any forum you commented on exposes a public read key in its page source (View Source → search `apiKey`). List the forum slugs to scan (comma-separated). Deletion uses the same v3 endpoint the web app calls, authenticated with your disqus.com `disqus` cookie (DevTools → Application → Cookies) |
| **Medium** | @handle + full `cookie` header | Log in to medium.com, DevTools → Network → any request → Request Headers → copy the entire `cookie` value. Reading uses Medium's public per-author RSS feed (recent ~20 posts); deletion calls the same `/_/graphql` `deletePost` mutation the web dashboard uses |
| **Pinterest** | user access token | developers.pinterest.com → create a free app → *Access Tokens* tab → generate a **user** access token with scopes `pins:read, pins:write, boards:read`. Lists every pin you created or saved (bookmark pagination); deletion is the v5 `DELETE /pins/{id}` call |
| **Tumblr** | consumer key + secret + OAuth token pair + blog names | tumblr.com/oauth/apps → register a free app (gives consumer key/secret) → on that page generate your user authorization (token + token secret). Reading works with just the consumer key; deletion needs the full OAuth1 pair. Comma-separated `blogs` for multiple blogs |
| **Search Engines** | identity terms (auto from Footprint) + optional CSE keys + optional IndexNow key | Fill the Footprint identity form (name/email/handles) and Connect — no credentials needed. Scans Google/Bing/DuckDuckGo/AOL with human pacing; Bing+DDG removal is automatic via IndexNow (key auto-generated), Google/AOL results queue to `google_removal_batch.txt` / `yahoo_removal_batch.txt` next to your database for one-time form submission. Optional: Custom Search API id + key (free 100 queries/day) for reliable Google scans |
| **ChatGPT / Claude / Grok / Perplexity** | full `cookie` header (one paste) | Log into the site normally, DevTools (F12) → Network → refresh → click any request to the site's own API → Request Headers → copy the entire value of `cookie`. These talk to each platform's private web API exactly as the logged-in browser does (no OAuth apps). Claude optionally takes an Organization ID — left blank it auto-detects. Deletion matches what the web UI's Delete button does: ChatGPT hides the chat (`is_visible:false`), Claude/Grok issue a hard DELETE, Perplexity fetches the thread's `read_write_token` then deletes by entry UUID |
| **Hacker News** | username + news.ycombinator.com session cookie | Log in to news.ycombinator.com, DevTools → Application → Cookies → copy the value of the `comment` cookie. Enumeration is via HN's official Algolia index (no auth); deletion uses HN's own hide link with your cookie |
| **Notion** | internal integration token (`ntn_...`) | Notion → Settings & members → My integrations → create one (or use an existing) → copy the token. The integration must be added to each page you want scanned/deleted (page ⋯ menu → Connections) |
| **GitLab** | personal access token (+ optional self-hosted base URL) | gitlab.com → Preferences → Access Tokens → scopes `api`. Blank base URL = gitlab.com; paste your instance URL for self-hosted |
| **Vimeo** | personal access token | vimeo.com → Settings → Apps & APIs → Personal Access Tokens → create with `private,public,interact,create,edit,delete` scopes |
| **WordPress.com** | username + application password (+ optional email) | WordPress.com → My Profile → Security → Application Passwords → add one. Set the email you comment with to also list/delete your comments across all your sites |
| **Quora** | username + full `cookie` header | Log in to quora.com, DevTools → Network → refresh → copy the entire `cookie` header value (must include `cf_clearance` if Cloudflare challenged you). Talks to Quora's own Relay/GraphQL endpoint with the page's session tokens; deletion is the same toggle-delete the web UI issues |
| **Printables (Prusa)** | full `cookie` header | Log in to account.prusa3d.com, DevTools → Network → copy the `cookie` header. No public API exists, so deletion drives the site's own profile-edit delete control (bottom of page) in a headless browser and verifies the success state |
| **MakerWorld (Bambu)** | full `cookie` header incl. `cf_clearance` | Log in to bambulab.com and copy the `cookie` header — the cancellation page is Cloudflare-challenged for headless clients, so `cf_clearance` must come from a browser that passed it. Deletion drives the site's own delete-account UI and verifies the success page |
| **Amazon (account closure)** | full `cookie` header | Log in to amazon.com, DevTools → Network → copy the `cookie` header. No public API exists: the closure request lives at the site's own privacy data-deletion page (step 1 of official help node GDK92DNLSGWTV6MP), so the flow drives its consent checkbox and “Close my Account” button in a headless browser. Amazon then emails/SMSes a confirmation you must reply to within five days — the irreversible step stays human by construction, and an unconfirmed request simply expires |
| **Twitch** | client id + secret, then click Authorize | dev.twitch.tv → Console → create an app (add redirect `http://localhost:4040/auth/twitch`) → copy Client ID + Secret. Scopes cover clips, VODs and follows; token auto-refreshes |
| **Spotify** | app Client ID, then click Authorize | developer.spotify.com → Dashboard → Create app (redirect `http://localhost:4040/auth/spotify`). No client secret — PKCE public-client flow. Un-likes tracks, deletes playlists, unfollows artists; token auto-refreshes |
| **Strava** | app Client ID + Secret, then click Authorize | strava.com/settings/api → create an application (callback domain `localhost:4040`). Deletes activities and unfollows athletes |
| **SoundCloud** | app client id + secret, then click Authorize | soundcloud.com → You → Apps (developers.soundcloud.com) → create an app with redirect `http://localhost:4040/auth/soundcloud`. OAuth 2.1 PKCE; deletes your uploads, un-likes tracks, deletes comments; token auto-refreshes |
| **DeviantArt** | app client id, then click Authorize | deviantart.com/developers/register → register a *Public* app (redirect `http://localhost:4040/auth/deviantart`). No secret — PKCE. Deletes deviations, journals and favourites; optionally scans comments you wrote on your own deviations; token auto-refreshes |
| **Microsoft Teams** | Azure app client id, then press 'Device login' | portal.azure.com → App registrations → New (any name, 'Mobile & desktop') → copy the Application (client) id. No redirect URI — device-code flow: sign in at microsoft.com/devicelogin with the shown code. Deletes messages in chats and team channels; token auto-refreshes |
| **Facebook Messenger** | user access token | Same free Meta app as the Facebook connector, generated with messaging permissions (paste the Facebook connector's token if it has them). Lists every conversation both directions (yours tagged 'You') and deletes individual messages |
| **Flickr** | API key + secret, then click Authorize | flickr.com → Settings → Apps & APIs → create an app (callback `http://localhost:4040/auth/flickr`). OAuth 1.0a with in-house HMAC-SHA1 signing; approve with 'Delete' permission. Deletes recent photos (API window ~500), albums and favourites |

> OAuth redirects use the port Lethean runs on — default **4040**, the single constant `DEFAULT_PORT` in `lethean/__init__.py`. Run on another port with `PORT=… python run.py` (or `LTHEAN_PUBLIC_BASE` behind a proxy) and the Connect dialog shows the exact live redirect string to register, so hints and token exchanges can never disagree.
| **Imgur** | user access token (+ username if auto-detect fails) | api.imgur.com/oauth2/add-client → create a private client, then open `https://api.imgur.com/oauth2/authorize?client_id=<id>&response_type=token` in your browser and copy the token. Deletes every image you posted plus your comments |
| **MyAnimeList** | Client ID + Secret (no browser step) | myanimelist.net → Account → API → create a Client ID/Secret. Uses the client-credentials grant. Removes anime/manga list entries and blogs |
| **WhatsApp** | `WASID` cookie (+ chat JIDs) | Log in to web.whatsapp.com, DevTools → Application → Cookies → copy the `WASID` value. List chats to scan: a contact's phone number with country code (14155551234) or a group ID from the group info screen (…@g.us). Uses WhatsApp Web's own `/ws/chat/{jid}/msg_list` history endpoint; delete = "delete for me" via `/ws/msg/{id}/delete` |
| **Snapchat** | `Authorization` header value (+ optional your-UUID) | Log in to snapchat.com/web, DevTools → Network → any request to web.snapchat.com → copy the full `Authorization` header (starts with `Bearer `). Talks gRPC-web straight to the web app's MessagingCoreService (the old internalapi host is dead): DeltaSync for the recent inbox + QueryConversations walked backwards per conversation. Your UUID (View Source → search `uuid`) makes 'you vs them' tagging reliable; it's also auto-mined from the token |
| **Steam** | `sessionid` + `steamLoginSecure` cookies | Log in to steamcommunity.com, DevTools → Application → Cookies → copy both values. SteamID is read out of steamLoginSecure automatically. Profile PII (About me / real name / location / custom URL) is read from the edit page's embedded JSON and cleared through the same `/edit/settings` save call; store reviews list from myreviews (delete via each review page's own delete form, token fetched fresh); forum posts are listed for awareness (Steam has no self-delete — a mod must remove them). Profile fields and reviews also support in-place **Edit** |
| **Yelp** | `userid` + full `cookie` header | Log in to yelp.com, open your profile and copy the userid from its URL (`userdetails?userid=…`), then paste the full cookie header of a www.yelp.com request. Parses your userdetails review cards (two parser strategies for Yelp's shifting DOM); delete posts the profile page's own ajax endpoint with the CSRF token from your session. Most bot-protected connector — on a VPN/DataDome may show a captcha even with valid cookies, and status tells you when that's happening |
| **Nextdoor** | full `cookie` header | Log in to nextdoor.com, DevTools → Network → any request to www.nextdoor.com → copy the entire `cookie` header (needs `sessionid` + `csrftoken`). Talks to the web app's own GraphQL endpoint (`/tools/graphql/api/graphql/`) with your session: on first scan it introspects the live schema and adapts its queries to whatever field names Nextdoor currently uses, so schema drift degrades to a status message instead of a broken connector |
| **TripAdvisor** | username + full `cookie` header | Log in to tripadvisor.com, DevTools → Network → copy the entire `cookie` header. Walks your profile's activity feed through the web app's batched GraphQL endpoint (pre-registered query ids mined from its JS bundles); delete is the site's own `ReviewsProxy_removeReview` mutation with reason `RESOLVED`. Falls back to parsing your profile page HTML if the query ids rotate. DataDome may captcha VPN IPs — status says so |
| **Gyazo** | full `cookie` header | Log in to gyazo.com, DevTools → Network → copy the entire `cookie` header. Lists your images through the web app's internal API (`/api/internal/images`, paginated) and batch-deletes via `/api/internal/images_deletions` with the CSRF token from the site's meta tag |
| **Facebook Pages** | user access token + Page id (or auto-detect) | Same 2-minute app setup as the Facebook connector, but the token needs `pages_read_engagement` + `pages_manage_posts`. Paste your Page ID/username — or leave it blank and it lists the Pages your account manages and picks one. Scans the Page's feed (`/{page_id}/feed`) and deletes/edits posts as the Page |

Email notes: scans walk folders newest-first (default `INBOX`; set more in the Login
form, e.g. `INBOX,Sent`). Keyword filters run **server-side** against subject,
sender and body — so deleting "all newsletters from X" never downloads the bodies.

## Adding a platform


Copy `lethean/platforms/bluesky.py` (the cleanest example) and implement:

```python
class MyConnector(Connector):
    name = "myservice"                 # stable id, used in URLs/DB
    display_name = "My Service"
    kinds = ["post", "comment"]        # filterable content types
    login_hint = "…"                   # shown in the Connect modal
    auth_fields = [("token", "Token")] # (config key, label)

    def status(self): …                # {'authenticated': bool, 'who': str, 'detail': str}
    def list_items(self, f): …         # yield Item(...) newest-first; stop when f.can_stop(ts)
    def delete_item(self, item): …     # raise on failure (404 = already gone is fine)
```

Then add the class to `REGISTRY` in `lethean/platforms/__init__.py`. That's it — the UI,
jobs, archive, stats and disappearing mode all pick it up automatically.

Tips:
* Prefer **official APIs** when they exist (Bluesky AT-Proto, Mastodon REST, GitHub REST) —
  browser-session connectors exist mostly because many platforms lack free write APIs.
* For cookie-based web APIs (like the X/Twitter connector here), note that query IDs / DOM
  change without notice; keep a fallback path and pace requests.
* `Item.extra` carries whatever your delete call needs (channel id, parent id, …).

## Files


```
run.py                     entry point (uvicorn) + single-instance guard call
lethean/instance_lock.py data-dir flock: one instance per data dir (B21)
lethean/server.py        API + job runner + scheduler thread
lethean/storage.py       SQLite schema (config/items/history/jobs/runs/net_devices)
lethean/network.py       LAN scanner: ARP/ping sweep, OUI lookup, mDNS names
lethean/data/oui.gz      bundled IEEE OUI vendor database (public domain)
lethean/filters.py       keyword/date/type filter engine (+ timeline early-stop)
lethean/archive.py       local archive writer (json + html)
lethean/backup.py        backup/restore: one .lethean bundle (optional AES-256-GCM)
lethean/platforms/       one connector per platform
lethean/ui/index.html    the whole UI (vanilla JS, no build step)
tools/smoke_test.py        offline tests: filters, storage, X parser, live API
```

## Privacy notes


* Binds to `127.0.0.1` only. Outbound requests go to the platforms you connect (and their
  CDNs) — plus exactly one optional thing: the update check. Settings → About's "Check for
  updates on startup" is **on by default** and probes GitHub Releases once per start — or
  daily / weekly / manual, your pick. It is an unauthenticated version probe: it carries
  nothing of yours, the setting is machine-local and never rides backups, and one toggle
  disables it. No analytics, no telemetry, nothing else phones home.
* The database file is ALWAYS encrypted at rest (Tier 1: random machine key — OS
  keyring when available, else a 0600 file beside the DB; Tier 2: your passphrase). The
  seal itself is a hybrid ML-KEM-768 (FIPS 203) + X25519 envelope over AES-256-GCM,
  validated against NIST's official test vectors — post-quantum **algorithmic diversity**
  around your key material, not a replacement for it: the envelope adds independent
  barriers should one primitive ever be broken or weakened, while your passphrase's entropy
  (or the machine key's randomness) remains the root of trust. Credentials are additionally
  vault-encrypted (AES-256-GCM) inside the database, so
  even a decrypted DB dump shows no plaintext secrets. Honest limit: an attacker with
  your whole disk AND the key file — or your running user account — still gets
  Tier-1 data; that is what the Tier-2 passphrase exists for. Lock down the folder anyway.
* To nuke everything: stop the server and delete `lethean-data/`.
* Outbound requests identify as a current desktop browser (Chrome 158 on Windows by default)
  instead of `python-httpx`, and every connector paces its calls (per-delete delays, page
  pacing). Rate limits are handled adaptively (E2): a batch a platform refuses as
  rate-limited cools down on a per-platform exponential backoff (2s → 120s cap,
  `Retry-After` honoured when sane) and retries — instead of burning through the batch
  item by item. A clean batch resets the streak and clears the cooldown; a batch still
  refused after the retries is counted as errors with an honest "left for a later run"
  log line. The Meta connectors' request helper backs off exponentially too
  (429 / Graph error codes 1 & 17).
  The browser identity is whatever you pick in Settings (presets: Chrome / Firefox / Safari
  across Windows, macOS, Linux, Android and iOS — a macOS Chrome never claims to be
  Windows); `LTHEAN_BROWSER=firefox|safari` or a raw `LTHEAN_UA="..."` override it for
  scripting. Versions live in `lethean/browser.py` — bump them
  now and then; being one or two releases behind "latest" is what most real users look like.



Every line of code, UI and documentation in this repo was written by locally
running open-weights models — **100% local inference, 0% cloud or online
models**: no cloud LLM API ever saw a prompt, no search-engine AI summaries
were used. The only machines involved were the owner's own hardware and the
local LAN. A person supplied the prompts, reviewed the output and pressed
run; the models did the rest.

**Internet access, and how it was kept honest.** Both models ran in
[Unsloth Studio](https://unsloth.ai) configured with internet access in two
deliberate ways:

* **Built-in "Search"** on every chat — plain web search, used for first-pass
  research and dependency lookups (pip packages, docs, CVE write-ups).
* **[BrowserOS-Neo](https://browseros.com)** — a dedicated Chromium-based
  agentic browser reached over MCP, for whenever the built-in search hit
  road blocks it couldn't pass (bot checks, "soul" tests, captchas). It browsed
  pages **manually, with no AI layer in between**: no external LLM providers,
  no search-engine AI summaries — the model read the actual pages so it never
  misread the context of people's problems and their fixes. Uses included
  researching CVEs to patch, comparing how other projects handled the same
  function calls, and catching current coding standards that post-date the
  models' training.
* The owner deliberately avoided Unsloth Studio's built-in browser: the app is
  driven through the Studio **web UI** (usable from any device on the network —
  desktop, phone, whatever room they're in — to keep long batched jobs
  moving), and inside that page the embedded browser got caught by uBlock Origin
  / NoScript filters and anti-framing detection on some sites, wasting tokens,
  power and time. An external MCP-driven Chromium sidesteps all of it.
* **Efficiency rules:** the agent was instructed to keep a memory markdown of
  issues it hit and the fixes that worked, so it never hammered the same site
  twice across sessions, and to pull dependencies (etc.) from the internet only
  as needed. Fewer calls, same answers.

* **Base/core build** — [Qwen3.8-27B](https://huggingface.co/Qwen/Qwen3.8-27B)
  (Apache-2.0), Unsloth Dynamic `UD-Q4_K_M` GGUF quant
  ([outsourc-e/Qwen3.8-27B-Unleashed-GGUF](https://huggingface.co/outsourc-e/Qwen3.8-27B-Unleashed-GGUF),
  the 16.5 GB `Qwen3.8-27B-Unleashed-UD-Q4_K_M.gguf`) — used to build the software
  from prompts initially. Served locally by
  [Unsloth Studio Desktop](https://unsloth.ai) on llama.cpp.
* **Polish / optimization / bug-fix pass** — [Qwen4-35B-A3B](https://huggingface.co/Qwen)
  UD `Q4_K_XL` GGUF with the **Q8_0 ngram table** — took over after the core was
  built and handled the code review, optimizations, bug fixes and hardening
 . This two-model workflow — build with
  one, polish with the other — is the daily-driver stack: the former from prompt
  initially, the latter to optimize after.
* **Hardware** — the quant is split across two consumer GPUs: an
  **AMD Radeon RX 7900 XT (20 GB)** and an **NVIDIA GeForce RTX 3060 (12 GB)**.
  Both are last-generation parts; together they hold the model plus context with
  room to spare. The point of this section is exactly that: a 27 B model on old,
  mixed-vendor hardware, running entirely offline, can ship a real application
  when it gets proper prompts and a working tool loop.
* **Timeline** — the repo's first commit landed **Dec 16, 2026**; twelve active
  development days later came the v1.0.0 release (**Dec 29–30**). Every
  date claimed here is git history's — nothing from before the repo existed is asserted.
  The second model's code-review, optimization and bug-fix pass followed in the days after.
* **Workflow** — Qwen3.8-27B produced the working program and base code
  (with a handful of broken functions); Qwen4-35B-A3B then ran the audit and
  bug-fix / optimization pass over it, and from there stayed on for polishing,
  feature work and hardening. Two models, one local pipeline, no cloud at any
  step.
* **Size of the result** — the shipped tree (Python backend + 54
  connectors, single-file UI, docs and screenshots) is over 2.8 million characters of code
  and text, measured on the shipped tree.

The cumulative session burn — prompt + completion tokens across every chat turn,
context re-sends included — lives in Unsloth Studio's own ledger: open the
**Profile tab under Settings** in the desktop app for totals, active days, peak
day, per-model breakdown and average / best tokens-per-second. Its export button
writes a CSV with one row per chat response or API request, if you want the
receipts.



Released under the **MIT license** (see `LICENSE`). The code in this repo is original;
we deliberately *import* our dependencies at runtime rather than vendoring them — so no
copyleft text lands in this tree even though the optional scapy backend is GPL-2.0. What we build on:

| Dependency | Used for | License |
|---|---|---|
| [FastAPI](https://fastapi.tiangolo.com) / [uvicorn](https://uvicorn.dev) | HTTP server + API | MIT / BSD-3 |
| [httpx](https://www.python-httpx.org) | all outbound platform requests | BSD-3 |
| [pydantic](https://docs.pydantic.dev) | request models | MIT |
| [bcrypt](https://github.com/pyca/bcrypt) | Proton Mail SRP password hash | Apache-2.0 / MIT |
| [Telethon](https://docs.telethon.dev) *(optional)* | Telegram MTProto connector | MIT (runtime import only) |
| [Playwright](https://playwright.dev) | Watch/prefill/verify windows, X cookie auto-capture, browser opt-outs, reverse-image search — Chromium engine auto-installs at first start | Apache-2.0 |
| [Scapy](https://github.com/secdev/scapy) *(optional)* | LAN scanner: true-ARP + mDNS backend | GPL-2.0 (lazy runtime import, never vendored — the zero-dependency fallback runs without it) |
| [keyring](https://github.com/jaraco/keyring) *(optional)* | OS-keyring storage for the Tier-1 machine key | not declared upstream — no LICENSE file in the repo or PyPI metadata; optional, with a 0600-file fallback |

Two pieces of *data* worth flagging for a clean open-source release:

* **The broker catalog** (`lethean/brokers_catalog.json`) was assembled from public
  broker directories and the domain lists shipped in other removal tools' UI assets —
  it's data, not code, but if you redistribute it commercially, re-verify each entry.
* **X's web API identifiers** live in `platforms/x_twitter.py`; like every
  cookie-based tool they come from X's own web client and rotate over time —
  when X changes them, that connector needs a refresh.

Platform APIs themselves are each service's terms; this app talks to them exactly as a
logged-in browser would, from your machine, with your credentials.
