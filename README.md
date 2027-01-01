# Lethean

**v1.7.2** — local-first privacy cleanup suite. No subscriptions, no cloud, no telemetry.

> **Beta software — read this first.** Lethean is not perfect and will not behave
> perfectly. You will run into issues; fixes land continuously as they are found.
> “v1.0.0” meant *first public release*, not *finished* — the 1.x line is actively
> built out. Bug reports and fixes are welcome, and this project will take as many
> as it can.

![Lethean demo](docs/screenshots/demo.webp)

*The full tour in ~22 seconds — every view holds long enough to read, then eases into the
next: dashboard → accounts → stored content → public footprint → broker catalog → hygiene
playbooks → network scanner → settings.*

## Why this exists

A lot of people are profiting off privacy efforts these days — charging a ridiculous amount
of money, and locking platforms and data brokers behind subscription tiers. I disapprove of
that business model, so I decided to make my own.

I've always appreciated privacy-first platforms: [Proton AG](https://proton.me)'s initiative,
[Tuta](https://tuta.com)'s work, and all the others standing up for privacy. What I wanted was
something I could run locally that achieves it all — without subscriptions, tiers, or any
other blockers. So: this runs 100% local on your system. You control your data and what goes
in — no one else's. I do not sell, market, or even attempt telemetry, because that goes
against my core philosophy.

## What it does

Lethean mass-deletes your social media footprint, locally. It connects to **56 services**
using logged-in browser sessions and each platform's own web APIs, stores everything it
scans in a local SQLite database, and lets you preview, filter and delete (or edit in
place) with one click. Beyond the core loop it tracks your public footprint, works through
a broker opt-out catalog, runs data-hygiene playbooks, and scans your local network.
Everything lives on your disk: database, credentials, archives.

**The capabilities, at a glance:**

- **Cleanup** — scan → filter (keywords / dates / types) → delete or edit in place, with an optional local archive written *before* the first deletion; archived videos get a one-click metadata check (embedded GPS coordinates, device model, creation time) so you know what to strip before sharing
- **Disappearing Mode** — per-platform “keep last N days” retention rules on a scheduler
- **Public footprint** — breach databases, Gravatar, GitHub, username enumeration, live web search; operator-style sweeps of paste sites, cloud buckets and leaked documents for your email, phone and handles; home-domain exposure (Certificate Transparency subdomains + open Elasticsearch); crypto-wallet on-chain checks; first/last-seen tracking so you watch exposure shrink
- **Search-engine removal** — Google / Bing / DuckDuckGo / AOL result sweeps, IndexNow deindex, removal-form batches
- **Broker opt-outs** — a 1,287-broker catalog (650 consumer-first, 568 California-registered behind a registry switch) with auto / browser / manual methods and inbox confirmation checking
- **Data hygiene** — credit freezes, employment-verification freezes, credential-exposure removal, web-archive takedowns, 15 reverse phone-lookup sites
- **Network scanner** — ARP sweep of your LAN, vendor lookup by MAC, first/last-seen history, diff between scans, MAC-rotation detection, per-device port deep-dives, mDNS/SSDP service inventory, and a stealth toggle that pauses all scheduled broadcasts
- **Reverse image search** — your stored images or your own file, fanned out to TinEye, Google Lens, Bing and Yandex
- **Templates** — 8 send-yourself letters (DMCA, NCII, cease & desist, DSAR, deletion, opt-out, removal, deindex); you send, never the app
- **Adults-content toolkit** — opt-in gated page: exposure detection, 18-site removal catalog, NCII takedown suite
- **Profiles** — unlimited identities in one app, each with its own logins, items and rules
- **CLI, auto-run, update check** — terminal wrapper for the same API; OS-login autostart; one optional outbound version probe, documented in Privacy notes

## Install & run

**Requirements:** Python 3.11+ (actively tested on 3.13 and 3.15) on Windows, macOS or
Linux. Nothing else — no accounts, no cloud, no container.

### 1. Install Python (pick your OS)

**Windows** — the installer from [python.org](https://www.python.org/downloads/), ticking
**“Add python.exe to PATH”** on the first screen; or from PowerShell:

```powershell
winget install -e --id Python.Python.3.13
```

**macOS** — with [Homebrew](https://brew.sh): `brew install python@3.13`; or the python.org
installer. Check with `python3 --version`.

**Fedora** — `sudo dnf install python3 python3-pip`

**Arch** — `sudo pacman -S python`

**Debian / Ubuntu** — `sudo apt install python3 python3-venv python3-pip`
(`python3-venv` is the package people miss.)

### 2. Get Lethean

**Clone** (recommended — `git pull` then carries updates):

```bash
git clone https://github.com/mydarkthawts/Lethean.git
cd Lethean
```

**Or download** — the green **Code** button → **Download ZIP**, extract it, and `cd` into
the extracted folder.

### 3. Install dependencies and run

```bash
python -m venv .venv
source .venv/bin/activate          # macOS / Linux
#  Windows (PowerShell): .venv\Scripts\Activate.ps1
pip install -r requirements.txt    # fastapi uvicorn httpx pydantic playwright telethon keyring
python run.py
  Lethean is running:  http://127.0.0.1:4040
```

Open that URL. Everything (database, credentials, archives) lives in `./lethean-data/` on
your disk. The watch-browser Chromium (playwright) downloads itself at first start — logged
in Settings → Logs; nothing walls you behind a manual install.

- **One data dir = one instance.** A second `python run.py` against the same folder refuses
  to start (the decrypted DB work copy has one fixed name per directory). Stop the first,
  or point the second elsewhere: `LTHEAN_DATA_DIR=/some/other/dir python run.py`. The
  guard is an OS-level lock that releases after crashes and power loss too.
- **First run waits for you.** A wizard walks you through creating your first profile; no
  data API answers until a profile exists. Existing installs are never gated.

## Screenshots

All screenshots and animations run against a sanitized demo instance — a fictional identity,
documentation-address-range LAN fixtures and demo broker states. Never real machine data.

*First run — the wizard is a hard gate: create your first profile before anything else
answers, then the “One last step” card offers to delete the empty seeded Default profile
or keep it.*
![First-run wizard](docs/screenshots/first-run-wizard.gif)

*Home — live dashboard: stat cards, recent jobs, 30-day cleanup chart. Every card jumps to its section.*
![Home](docs/screenshots/home.png)

*Search engine results — engine boxes over every result page found for your identity terms, with PRESENT/REMOVED status.*
![Stored content](docs/screenshots/searchengines.png)

*Cleanup — filters, preview and delete controls pinned in the sticky header; only the results list scrolls.*
![Cleanup](docs/screenshots/account-cleanup.png)

*Accounts — the All tab: every connector with its stored-item counts; green dot and border
mark live sessions (three demo sessions shown). Filter chips narrow by category.*
![Accounts](docs/screenshots/accounts-tabs.png)

*Reverse image search — stored images or your own file, fanned out to four engines; “Search in app” opens a real browser window for any CAPTCHA.*
![Reverse image search](docs/screenshots/revimg-page.png)

*Automations — Disappearing Mode rules per platform: keep-only-N-days windows, optional archiving, “run enabled now”.*
![Automations](docs/screenshots/automations.png)

*Public footprint — your identity everywhere it shows up on the open web, with first/last-seen tracking.*
![Footprint](docs/screenshots/footprint.png)

*Data brokers — catalog with the ⭐ top-priority tab, per-broker status and inbox confirmation checking.*
![Brokers](docs/screenshots/brokers-priority.png)

*Settings — all nine tabs in one loop: privacy & consent (the two switches gating every
OS-level probe, off by default), appearance (themes, high contrast, languages),
navigation, notifications, time & timezone, startup, data & storage, logs, about.*
![Settings tabs](docs/screenshots/settings-tabs.gif)

*Network + Your Device — one loop: the LAN sweep with vendor lookup, first/last-seen and
the what-changed diff, then the device page (interfaces, gateways, DNS, firewall, listening
ports). Device probing stays off until you enable it, and consent never travels with backups.*
![Network and device](docs/screenshots/network-device.gif)

*Data hygiene — all seven tabs in one loop: credit freezes, employment verification,
California DROP requests, file requests, phone-lookup checks, credential exposure and
web-archive takedowns.*
![Hygiene tabs](docs/screenshots/hygiene-tabs.gif)

*Templates — pick a letter, fill the fields, live preview, copy or download. You send it.*
![Templates](docs/screenshots/templates.png)

*Adults — gated page: exposure detection, the 18-site catalog with honest automation tiers, NCII suite.*
![Adults](docs/screenshots/adults-page.png)

## Platforms (56)

X/Twitter · Facebook · **Facebook Pages/Business** · **Facebook Messenger** · Instagram ·
Threads · LinkedIn · Slack · Discord · Reddit · Bluesky · Mastodon (any instance) · GitHub ·
GitLab · YouTube · Vimeo · TikTok · Telegram · Stack Exchange · Disqus · Medium · Pinterest ·
Tumblr · WordPress.com · Quora · Printables · MakerWorld · Amazon · Hacker News · Notion ·
Twitch · **Microsoft Teams** · **Spotify** · **Strava** · **Flickr** · **Imgur** ·
**MyAnimeList** · **SoundCloud** · **DeviantArt** · **WhatsApp** · **Snapchat** · **Steam** ·
**Yelp** · **Nextdoor** · **TripAdvisor** · **Gyazo** · **Search Engines** (Google/Bing/DuckDuckGo/AOL) ·
Gmail · Outlook/Microsoft 365 · Proton Mail · **ChatGPT** · **Claude** · **Grok** · **Perplexity**

Add more by copying one of the files in `lethean/platforms/` — see “Adding a platform” below.

## How the core loop works

1. **Scan** — walks the platform and stores everything locally; items are keyed
   `(platform, account, kind, remote_id)`, so re-scans are cheap and stats instant.
2. **Judge** — OR-matched keyword filters and date ranges run against stored items.
3. **Delete or edit** — a job thread deletes matches or overwrites them in place with your
   replacement text; every outcome is recorded (`PRESENT → DELETED / EDITED`); per-connector
   pacing and 429 backoff built in.
4. **Archive (optional)** — deleted items are written to a local JSON + HTML bundle *before*
   they're gone; a failed archive aborts the job rather than deleting without your copy.
   Media attachments stream into the bundle; an optional passphrase seals it AES-256-GCM.

On top of that: Disappearing Mode scheduling, the 30-day deletion chart, deep content types
(X likes + DMs, FB comments, LinkedIn DMs, AI-chat histories, …), and in-place editing where
the platform allows it (Reddit, X text tweets, Mastodon, GitHub, Stack Exchange, Discord,
Telegram, Slack, Facebook/Threads, Steam).

## Connecting your accounts (55 account connectors)

Everything you paste is vault-encrypted (AES-256-GCM) inside the local database — never
plaintext, even in a decrypted dump. Most of the credential-hunting is already automated:

- **Log in as usual** — 24 of the 56 connectors open a visible browser window (a “door”):
  you pass the login / captcha / 2FA with your own hand — the control is never circumvented —
  and Lethean picks up the session automatically: cookies for cookie-auth platforms, named
  session cookies for X, LinkedIn and Steam, and even Discord's web token from the logged-in
  window. No DevTools, no token-grabber extensions.
- **One-click OAuth** — Reddit, Twitch, Spotify, Strava, SoundCloud, DeviantArt, Flickr,
  Microsoft Teams and Stack Exchange need an app id at most, then an Authorize button.
- **Auto-detection** — Steam reads your SteamID out of the cookie, Snapchat mines your UUID
  from the token, Facebook Pages lists your pages, Threads reuses the Facebook token.
- **Honest remainders** — a few platforms only issue credentials through their own free
  developer portals (Meta, Slack, GitHub, GitLab, Notion, Slack-style API tokens, IMAP app
  passwords). Where a paste remains, the hint says exactly where it comes from — no ritual
  is presented as automation when it isn't.

No subscription and no third-party server appears anywhere in the content loop.

## Privacy & security

- **Local-first.** The database, credentials and archives live in `./lethean-data/` on your
  machine. No telemetry, no accounts, no phone-home — except the one optional outbound
  request below.
- **Encryption at rest.** Always-on Tier-1 machine key plus an optional Tier-2 passphrase
  (AES-256-GCM) for the database and for archive bundles.
- **Consent gates.** Network scanning and local device inspection are separate opt-in
  switches, off by default, per machine, and never ride backups.
- **The one outbound request.** The update check is an unauthenticated version probe to
  GitHub Releases. On by default at startup; switch to daily / weekly / manual in Settings.
  It carries nothing of yours. Machine-local setting; never rides backups.
- **Backups.** Export to one portable `.lethean` file with an optional passphrase; machine
  keys and consent never travel with it.
- **Irreversible stays human.** Deletes, submissions and takedowns are your clicks. The app
  fills and prepares; it never submits on your behalf.

## Built with

The base/core software was built with **Qwen3.8-27B UD-Q4_K_M**; the polish, optimization and
bug-fix passes after it were done with **Qwen4-35B-A3B UD-Q4_K_XL with the Q8_0 ngram table**.
That pairing is the daily-driver stack this project was developed on. Full attributions
(keyring, cryptography, python-multipart and the rest) live in-app under Settings → About.

## Command-Line API & Scripting

The whole application exposes a JSON API on `http://127.0.0.1:4040` (loopback-only by
design, same-origin guard blocks cross-site callers). Two ways to script against it:

**1. The CLI** — `python lethean.py <command>` (or `python -m lethean`). Subcommands:

```bash
python lethean.py serve              # start the server (foreground)
python lethean.py platforms          # list connectors + state
python lethean.py status             # one-screen overview
python lethean.py scan reddit --keyword example --kind post --cap 50
python lethean.py items reddit --status present --limit 20
python lethean.py delete reddit --keyword example --yes
python lethean.py jobs               # recent cleanup jobs
python lethean.py history            # activity trail
python lethean.py brokers            # data-broker connector status
python lethean.py broker-submit fastpeoplesearch
python lethean.py network            # run a network scan (consent gate applies)
python lethean.py export             # export the database
python lethean.py update             # check + apply updates
python lethean.py --json platforms   # machine-readable output (every command)
```

Filters: `--keyword`, `--kind`, `--since`, `--until` on scan/delete. `--profile <name>`
switches the account profile; `--url http://host:port` targets a remote instance (rare;
loopback is the default). Delete asks to confirm unless `--yes`; `--action dry_run`
walks + counts without touching anything.

**The argument surface, inventoried.** Every command accepts `--url`, `--profile` and
`--json`, before or after the subcommand (`python lethean.py update --json` works).
Per command: `serve --port <n>` (default 4040); `platforms --connected`; `scan <platform>
--keyword --kind --since --until --cap <n>` (cap defaults to 300); `items <platform>
--limit <n> --status <present|removed|…> --kind`; `delete <platform>` with the same filters
plus `--yes` and `--action dry_run`. The rest (`version`, `status`, `jobs`, `history`,
`brokers`, `broker-submit <broker>`, `network`, `export`, `update`) take no extra flags.

The server itself is configured with environment variables rather than flags: `PORT`
(default 4040), `HOST` (default 127.0.0.1 — leave it; the UI has no authentication and
binds loopback-only by design), `LTHEAN_DATA_DIR` (default `./lethean-data`), and
`LTHEAN_OPEN_BROWSER=1` to open a browser tab once the server answers.

**2. Raw HTTP** — for scripts or integrations that prefer `curl`/`requests` over the CLI:

```bash
# Status / overview
curl http://127.0.0.1:4040/api/dashboard
curl http://127.0.0.1:4040/api/platforms

# Scan + delete flow (same as the UI)
curl -X POST http://127.0.0.1:4040/api/reddit/scan \
  -H 'Content-Type: application/json' \
  -d '{"profile":"default","filter":{"keywords":["example"],"types":["post"]}}'

curl -X POST http://127.0.0.1:4040/api/reddit/delete \
  -H 'Content-Type: application/json' \
  -d '{"profile":"default","filter":{"keywords":["example"]},"item_ids":[123,456]}'

# Poll the job
JOB_ID=<id from delete response>
curl http://127.0.0.1:4040/api/jobs/$JOB_ID

# Items
curl 'http://127.0.0.1:4040/api/reddit/items?status=present&limit=20'
curl 'http://127.0.0.1:4040/api/reddit/stats'

# Profiles
curl http://127.0.0.1:4040/api/profiles
curl -X POST http://127.0.0.1:4040/api/profiles \
  -H 'Content-Type: application/json' \
  -d '{"name":"work","region":"EU"}'
```

Every endpoint answers JSON; the delete route returns `{"job_id": N}` — poll
`/api/jobs/N` until `state` is `done`. Filters use the same shape the UI uses:
`{"keywords": [...], "since": "2025-01-01", "until": "2025-12-31",
"types": [...], "max_items": 500}`.

## Versioning

Current version **1.5.0** (2026-12-31). Full history in-app: Settings → Changelog. The 0.x
line was development; v1.0.0 was the first public release; the 1.x line is actively built
out — feature rounds ship with the battery green and a changelog entry.

## Adding a platform

The connector interface is small: subclass `Connector`, implement `status`, `list_items` and
`delete_batch`, declare `auth_fields` (and a `door` if the platform's auth is a live web
session), drop the file in `lethean/platforms/`, register it in `__init__.py`. Each missing
feature is a self-contained addition — no local ML filter and no mobile app are deliberate
simplifications at personal-use scale.

---

*Lethean is a personal-use privacy tool, not legal advice. The templates are starting points;
the letters are yours to send.*
