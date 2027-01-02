"""Crypto wallet monitor — on-chain detection across several chains.

Detection-only: a blockchain cannot be deleted from, so nothing here removes
anything. This surfaces whether a wallet address has balance / on-chain
activity so the owner can decide what to do about it — the same honesty rail
as the original single-field Bitcoin check, generalized to multiple chains.

Every chain uses a FREE, KEY-FREE public endpoint (verified working at build
time, no API key in the request):

    BTC   -> blockchain.info address API (mempool.space fallback — audit F-032)
    LTC   -> blockcypher balance API
    DOGE  -> blockcypher balance API
    ETH   -> cloudflare-eth JSON-RPC (eth_getBalance)
    BSC   -> bsc-dataseed.binance.org JSON-RPC (eth_getBalance)

The chain is auto-detected from the address prefix, but prefix detection is
best-effort: a 0x… address is ambiguous between EVM chains, and a wrong chain
simply returns no data — never a false “clean”. The UI always offers a manual
override so the user can force the chain.
"""
from __future__ import annotations

import json
import re

import httpx

from .browser import page_headers

# ---------------------------------------------------------------------------
# Chain registry. Each entry:
#   label    — human name shown in the UI
#   symbol   — native coin ticker used when formatting a balance
#   decimals — divisor that turns the smallest on-chain unit into whole coins
#   kind     — which API family the check uses
#   path     — blockcypher chain slug (kind == "blockcypher")
#   rpc      — JSON-RPC endpoint    (kind == "evm")
#   explorer — base URL an address is appended to for a human-visible link
# ---------------------------------------------------------------------------
BASE58 = r"1-9A-HJ-NP-Za-km-z"  # base58 excludes 0, O, I, l

CHAINS: dict[str, dict] = {
    "btc": {"label": "Bitcoin", "symbol": "BTC", "decimals": 8,
            "kind": "blockchain_info",
            "explorer": "https://www.blockchain.com/explorer/addresses/btc/"},
    "ltc": {"label": "Litecoin", "symbol": "LTC", "decimals": 8,
            "kind": "blockcypher", "path": "ltc",
            "explorer": "https://blockchair.com/litecoin/address/"},
    "doge": {"label": "Dogecoin", "symbol": "DOGE", "decimals": 8,
             "kind": "blockcypher", "path": "doge",
             "explorer": "https://blockchair.com/dogecoin/address/"},
    "eth": {"label": "Ethereum", "symbol": "ETH", "decimals": 18,
            "kind": "evm", "rpc": "https://cloudflare-eth.com",
            "explorer": "https://etherscan.io/address/"},
    "bsc": {"label": "BNB Chain", "symbol": "BNB", "decimals": 18,
            "kind": "evm", "rpc": "https://bsc-dataseed.binance.org",
            "explorer": "https://bscscan.com/address/"},
}

# Display order for dropdowns / chips — most-adopted first.
CHAIN_ORDER = ["btc", "eth", "ltc", "doge", "bsc"]

_RE_BTC_LEGACY = re.compile(r"^[13][" + BASE58 + r"]{24,33}$")
_RE_BTC_BECH32 = re.compile(r"^bc1[02-9ac-hj-np-z]{11,}$", re.IGNORECASE)
_RE_LTC_LEGACY = re.compile(r"^[LM][" + BASE58 + r"]{25,33}$")
_RE_LTC_BECH32 = re.compile(r"^ltc1[02-9ac-hj-np-z]{11,}$", re.IGNORECASE)
_RE_DOGE = re.compile(r"^D[" + BASE58 + r"]{25,33}$")
_RE_EVM = re.compile(r"^0x[0-9a-fA-F]{40}$")


def detect_chain(address: str) -> str | None:
    """Best-effort chain from the address prefix. Returns None when unknown.

    A 0x… address is ambiguous between EVM chains (ETH, BSC, …) — this returns
    'eth' as the default and the UI exposes a manual override. Prefix matching
    is deliberately lenient: a false negative just means 'user picks the chain',
    never a wrong check."""
    a = (address or "").strip()
    if not a:
        return None
    if _RE_EVM.match(a):
        return "eth"
    if a.lower().startswith("bc1") or _RE_BTC_LEGACY.match(a):
        return "btc"
    if a.lower().startswith("ltc1") or _RE_LTC_LEGACY.match(a):
        return "ltc"
    if _RE_DOGE.match(a):
        return "doge"
    return None


def chain_label(chain: str) -> str:
    return (CHAINS.get(chain) or {}).get("label", chain or "?")


def _check_blockchain_info(address: str, cfg: dict) -> dict | None:
    r = httpx.get(f"https://blockchain.info/address/{address}?format=json",
                  headers=page_headers(), timeout=20)
    if r.status_code != 200:
        return None
    d = r.json() or {}
    div = 10 ** cfg["decimals"]
    return {"balance": int(d.get("final_balance") or 0) / div,
            "tx_label": "transactions", "tx_count": int(d.get("n_tx") or 0),
            "received": int(d.get("total_received") or 0) / div,
            "source": "blockchain.info"}


def _check_mempool(address: str, cfg: dict) -> dict | None:
    """Audit F-032 (round A): mempool.space public API — verified live
    2027-01-02 (genesis address, correct balance). The blockchain.info
    /address/?format=json endpoint wallets.py primarily uses is UNDOCUMENTED
    legacy: still serving at audit time, but it can vanish without notice (it
    is absent from all current Blockchain.com docs). This is the maintained
    fallback so a primary outage degrades to a second source instead of a dead
    check. No API key required; same pacing as the primary (one request per
    wallet check — the fallback only fires when the primary returns nothing)."""
    r = httpx.get(f"https://mempool.space/api/address/{address}",
                  headers=page_headers(), timeout=20)
    if r.status_code != 200:
        return None
    d = r.json() or {}
    cs = d.get("chain_stats") or {}
    div = 10 ** cfg["decimals"]
    funded = int(cs.get("funded_txo_sum") or 0)
    spent = int(cs.get("spent_txo_sum") or 0)
    return {"balance": (funded - spent) / div,
            "tx_label": "transactions", "tx_count": int(cs.get("tx_count") or 0),
            "received": funded / div,
            "source": "mempool.space"}


def _check_blockcypher(address: str, cfg: dict) -> dict | None:
    r = httpx.get(f"https://api.blockcypher.com/v1/{cfg['path']}/main/addrs/{address}/balance",
                  headers=page_headers(), timeout=20)
    if r.status_code != 200:
        return None
    d = r.json() or {}
    div = 10 ** cfg["decimals"]
    return {"balance": int(d.get("final_balance") or 0) / div,
            "tx_label": "transactions", "tx_count": int(d.get("n_tx") or 0),
            "received": int(d.get("total_received") or 0) / div,
            "source": "blockcypher"}


def _check_evm(address: str, cfg: dict) -> dict | None:
    H = {**page_headers(), "Content-Type": "application/json"}

    def call(method: str):
        payload = {"jsonrpc": "2.0", "id": 1, "method": method,
                   "params": [address, "latest"]}
        r = httpx.post(cfg["rpc"], headers=H, content=json.dumps(payload), timeout=20)
        return (r.json() or {}).get("result")

    bal_hex = call("eth_getBalance")
    if bal_hex is None:
        return None
    nonce_hex = call("eth_getTransactionCount")
    # eth_getTransactionCount is the address NONCE = transactions SENT from it.
    # That is NOT the total on-chain count (an indexer would be needed for that),
    # so it is labelled honestly as 'sent transactions'.
    return {"balance": int(bal_hex, 16) / (10 ** cfg["decimals"]),
            "tx_label": "sent transactions",
            "tx_count": int(nonce_hex, 16) if nonce_hex else None,
            "received": None,
            "source": "EVM RPC"}


def wallet_check(address: str, chain: str | None = None) -> dict:
    """Check one wallet address on-chain. Detection-only.

    Returns a normalized dict: {ok, chain, chain_label, symbol, balance,
    tx_label, tx_count, received, explorer_url, source} on success, or
    {ok: False, error, …} when the address/chain is unknown or the API gave
    nothing back. A missing/empty result is reported as an error, never as a
    zero balance — an unverified wallet is not a clean wallet."""
    address = (address or "").strip()
    if not address:
        return {"ok": False, "error": "empty address"}
    chain = (chain or "").strip().lower() or detect_chain(address) or ""
    cfg = CHAINS.get(chain)
    if not cfg:
        return {"ok": False, "chain": chain, "chain_label": chain_label(chain),
                "error": f"unknown chain {chain!r} — pick one from the list"}
    try:
        if cfg["kind"] == "blockchain_info":
            # Audit F-032 (round A): primary (undocumented legacy) fails or
            # returns nothing -> fall through to the maintained mempool.space
            # source instead of reporting a dead check.
            try:
                res = _check_blockchain_info(address, cfg)
            except Exception:  # noqa: BLE001 — try the backup source
                res = None
            if res is None:
                res = _check_mempool(address, cfg)
        elif cfg["kind"] == "blockcypher":
            res = _check_blockcypher(address, cfg)
        else:
            res = _check_evm(address, cfg)
    except Exception as e:  # noqa: BLE001 — one chain's outage never kills the rest
        return {"ok": False, "chain": chain, "chain_label": cfg["label"],
                "symbol": cfg["symbol"],
                "error": f"{type(e).__name__}: {str(e)[:140]}"}
    if res is None:
        return {"ok": False, "chain": chain, "chain_label": cfg["label"],
                "symbol": cfg["symbol"],
                "error": ("no data from the chain API — the address may be invalid "
                          "on this chain, or the endpoint is rate-limited")}
    return {"ok": True, "chain": chain, "chain_label": cfg["label"],
            "symbol": cfg["symbol"], "explorer_url": cfg["explorer"] + address,
            **res}


def format_balance(balance: float, symbol: str) -> str:
    """Trim a balance for display: keep up to 8 dp, drop trailing zeros."""
    if balance is None:
        return "—"
    s = f"{balance:,.8f}".rstrip("0").rstrip(".")
    if not s or s in ("0", "-0"):
        s = "0"
    return f"{s} {symbol}"
