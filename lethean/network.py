"""Local network scanner — ARP sweep + IEEE OUI vendor lookup + optional mDNS names.

Two backends, picked at scan time:
  * scapy (preferred): true ARP request/reply sweep — finds hosts that ignore
    ICMP — plus a short mDNS listen for friendly hostnames. Needs scapy
    (and Npcap on Windows).
  * stdlib fallback: parallel ICMP pings + reading the OS ARP table. Zero
    extra dependencies, works everywhere; misses devices that block ping.

Devices are keyed by MAC (not IP) so history survives DHCP churn. The IEEE
OUI database is public domain; we bundle a gzip copy in data/oui.gz and the
user can refresh it from the UI (POST /api/network/oui-refresh).
"""
from __future__ import annotations

import gzip
import ipaddress
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

_BUNDLED_OUI = Path(__file__).parent / "data" / "oui.gz"
_oui_cache: dict[str, str] | None = None
_oui_lock = threading.Lock()


# Q4: best-effort network probes fail often and harmlessly (scapy layer parsing,
# missing system tools, permission walls) — but swallowing every exception silently
# erodes trust in "did my deletion happen?". Each swallow now records a warning
# where a human can see it (server stderr) and in PROBE_WARNINGS for diagnostics.
PROBE_WARNINGS: list[str] = []


def _probe_warn(exc: BaseException, what: str) -> None:
    msg = f"{what}: {type(exc).__name__}: {exc}"
    PROBE_WARNINGS.append(msg)
    print(f"[network] probe warning — {msg}", file=sys.stderr)


def _user_oui_path() -> Path:
    """B14: refreshed OUI data lives under DATA_DIR, never inside the installed
    package (site-packages may be read-only). Mirrors server._resolve_data_dir:
    $LTHEAN_DATA_DIR, else ./lethean-data."""
    env = os.environ.get("LTHEAN_DATA_DIR")
    return (Path(env) if env else Path("lethean-data")) / "oui.gz"

# --------------------------------------------------------------------------- OUI

def _load_oui() -> dict[str, str]:
    global _oui_cache
    with _oui_lock:
        if _oui_cache is None:
            data: dict[str, str] = {}
            # B14: prefer a refreshed copy under DATA_DIR; fall back to the copy
            # bundled with the package.
            for path in (_user_oui_path(), _BUNDLED_OUI):
                try:
                    with gzip.open(path, "rt", encoding="utf-8", errors="replace") as f:
                        for line in f:
                            oui, _, name = line.partition("\t")
                            if oui and name:
                                data[oui.strip().upper()] = name.strip()
                    if data:
                        break
                except OSError:
                    continue
            _oui_cache = data
        return _oui_cache


def refresh_oui(url: str = "https://standards-oui.ieee.org/oui/oui.txt") -> int:
    """Re-download the public-domain IEEE OUI list and re-bundle it. Returns entry count."""
    import urllib.request

    pat = re.compile(r"^([0-9A-Fa-f]{2}[-:][0-9A-Fa-f]{2}[-:][0-9A-Fa-f]{2})\s+\(hex\)\s+(.+?)\s*$")
    entries: dict[str, str] = {}
    req = urllib.request.Request(url, headers={"User-Agent": (__import__("lethean.browser", fromlist=["user_agent"]).user_agent())})
    with urllib.request.urlopen(req, timeout=60) as r:
        raw = r.read().decode("utf-8", "replace")
    for line in raw.splitlines():
        m = pat.match(line)
        if m:
            entries[m.group(1).upper().replace("-", ":")] = m.group(2).strip()
    # B14: write under DATA_DIR (package dir can be read-only when pip-installed)
    # and atomically (temp file + os.replace) so a crash mid-write can never
    # corrupt the OUI database.
    target = _user_oui_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(target.name + ".tmp")
    with gzip.open(tmp, "wt", encoding="utf-8", compresslevel=9) as out:
        for oui in sorted(entries):
            out.write(f"{oui}\t{entries[oui]}\n")
    os.replace(tmp, target)
    global _oui_cache
    with _oui_lock:
        _oui_cache = entries
    return len(entries)


def oui_count() -> int:
    return len(_load_oui())


def oui_vendor(mac: str) -> str:
    m = (mac or "").replace("-", ":").upper()
    if not re.fullmatch(r"[0-9A-F]{2}(:[0-9A-F]{2}){5}", m):
        return ""
    return _load_oui().get(m[:8], "")


# ------------------------------------------------------------------ device guess
DEVICE_RULES: list[tuple[str, str]] = [
    (r"raspberry pi", "Raspberry Pi single-board computer"),
    (r"apple", "Apple device — iPhone / iPad / Mac"),
    (r"amazon", "Amazon device — Echo / Fire TV / e-reader"),
    (r"google|nest", "Google device — Nest / Pixel / Chromecast"),
    (r"roku", "Roku streaming player"),
    (r"sonos", "Sonos smart speaker"),
    (r"\bring\b|wemo", "Ring / Wemo smart-home device"),
    (r"lutron|inovelli|ge jg", "Smart switch / lighting"),
    (r"samsung", "Samsung device — phone / TV / appliance"),
    (r"lg electronics", "LG device — TV / appliance"),
    (r"xiaomi|huami|mi tech", "Xiaomi device — phone / smart home"),
    (r"oneplus", "OnePlus phone"),
    (r"motorola", "Motorola phone"),
    (r"hmd global|nokia", "Nokia phone"),
    (r"sony", "Sony device — TV / camera / console"),
    (r"dell|lenovo|hewlett|hp inc", "PC / laptop"),
    (r"asustek|asus", "ASUS PC or router"),
    (r"tp-link|tplink", "TP-Link router / networking gear"),
    (r"netgear", "Netgear router / networking gear"),
    (r"ubiquiti", "Ubiquiti network gear"),
    (r"linksys|cisco", "Cisco / Linksys networking gear"),
    (r"mikrotik", "MikroTik router / switch"),
    (r"aruba", "Aruba networking gear"),
    (r"intel corp", "PC or server (Intel NIC)"),
    (r"realtek", "PC or IoT device (Realtek NIC)"),
    (r"broadcom|brcm", "PC or network gear (Broadcom NIC)"),
    (r"qualcomm atheros", "Router / SoC (Qualcomm Atheros)"),
    (r"espressif", "Wi-Fi IoT device (Espressif ESP chip)"),
    (r"silicon labs", "IoT device (Silicon Labs radio)"),
    (r"nxp semiconductors", "Embedded / IoT device (NXP)"),
    (r"bosch|siemens|signify|philips", "Smart home / industrial device"),
]
_DEVICE_RE = [(re.compile(p, re.I), label) for p, label in DEVICE_RULES]


def guess_device(vendor: str) -> str:
    v = vendor or ""
    if not v:
        return ""
    for rx, label in _DEVICE_RE:
        if rx.search(v):
            return label
    return ""


# ------------------------------------------------------------------- detection

def has_scapy() -> bool:
    try:
        import scapy  # noqa: F401
        return True
    except ImportError:
        return False


def _outbound_ip() -> str:
    """UDP connect trick — no packet is actually sent, so it's quiet on the LAN."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 68))
        return s.getsockname()[0]
    finally:
        s.close()


def _prefix_win(ip: str) -> int | None:
    try:
        raw = subprocess.run(["ipconfig"], capture_output=True, text=True, timeout=8).stdout
    except Exception:
        return None
    cur = None
    for line in raw.splitlines():
        s = line.strip()
        m = re.match(r"IPv4 Address[^0-9]*(\d{1,3}(?:\.\d{1,3}){3})", s)
        if m:
            cur = m.group(1)
            continue
        m = re.match(r"Subnet Mask[^0-9]*(\d{1,3}(?:\.\d{1,3}){3})", s)
        if m and cur == ip:
            try:
                return ipaddress.IPv4Network(f"0.0.0.0/{m.group(1)}").prefixlen
            except ValueError:
                return None
    return None


def _prefix_posix(ip: str) -> int | None:
    if os.path.exists("/proc/net/fib_trie") and shutil.which("ip"):
        try:
            import json

            raw = subprocess.run(["ip", "-o", "-j", "addr"], capture_output=True,
                                 text=True, timeout=5).stdout
            for iface in json.loads(raw or "[]"):
                for a in iface.get("addrs", []):
                    if a.get("local") == ip and a.get("prefixlen"):
                        return int(a["prefixlen"])
        except Exception as e:
            _probe_warn(e, 'in _prefix_posix')
    try:
        raw = subprocess.run(["ifconfig"], capture_output=True, text=True, timeout=5).stdout
    except Exception:
        return None
    m = re.search(r"inet\s+" + re.escape(ip) + r"\s+netmask\s+(0x[0-9a-fA-F]+)", raw)
    if m:
        b = int(m.group(1), 16).to_bytes(4, "little")
        return bin(int.from_bytes(b, "big")).count("1")
    return None


def detect_network() -> ipaddress.IPv4Network:
    """Best-effort local subnet for this machine. Falls back to /24."""
    try:
        ip = _outbound_ip()
    except OSError:
        return ipaddress.ip_network("192.168.1.0/24")
    prefix = _prefix_win(ip) if sys.platform == "win32" else _prefix_posix(ip)
    try:
        return ipaddress.ip_network(f"{ip}/{prefix or 24}", strict=False)
    except ValueError:
        return ipaddress.ip_network("192.168.1.0/24")


# ---------------------------------------------------------------------- sweeps

def _sweep_scapy(net: ipaddress.IPv4Network, iface: str | None, timeout: float) -> list[tuple[str, str]]:
    from scapy.all import ARP, Ether, srp

    found: list[tuple[str, str]] = []

    def probe(ip: str):
        try:
            ans, _ = srp(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=ip), timeout=timeout,
                         retx=1, verbose=0, iface=iface)
            for p in ans:
                if p.haslayer(ARP()) and p[ARP].op == 2:
                    found.append((ip, p[ARP].hwsrc))
        except Exception as e:
            _probe_warn(e, 'in probe')

    with ThreadPoolExecutor(max_workers=64) as ex:
        # N1: net.hosts() yields IPv4Address objects — srp's argv needs plain str
        list(ex.map(lambda a: probe(str(a)), net.hosts()))
    return found


def _arp_table() -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    if os.path.exists("/proc/net/arp"):
        with open("/proc/net/arp", encoding="ascii", errors="replace") as f:
            next(f, None)
            for line in f:
                parts = line.split()
                if len(parts) >= 5 and parts[3] != "00:00:00:00:00":
                    out.append((parts[0], parts[3]))
        return out
    try:
        raw = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=5).stdout
    except Exception:
        return out
    for m in re.finditer(
            r"(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9A-Fa-f]{2}[-:][0-9A-Fa-f]{2}[-:][0-9A-Fa-f]{2}[-:][0-9A-Fa-f]{2}[-:][0-9A-Fa-f]{2})",
            raw):
        out.append((m.group(1), m.group(2).replace("-", ":")))
    for m in re.finditer(r"\((\d{1,3}(?:\.\d{1,3}){3})\)\s+at\s+([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})", raw):
        out.append((m.group(1), m.group(2)))
    return out


def _sweep_stdlib(net: ipaddress.IPv4Network) -> list[tuple[str, str]]:
    win = sys.platform == "win32"

    def ping(ip: str):
        if win:
            cmd = ["ping", "-n", "1", "-w", "800", ip]
        elif os.path.exists("/proc/net/fib_trie"):
            cmd = ["ping", "-c", "1", "-W", "1", ip]  # Linux: -W is seconds
        else:
            cmd = ["ping", "-c", "1", "-W", "1000", ip]  # macOS / BSD: -W is ms
        try:
            subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=4)
        except Exception as e:
            _probe_warn(e, 'in ping')

    with ThreadPoolExecutor(max_workers=64) as ex:
        # N1: net.hosts() yields IPv4Address objects — the ping argv needs plain str
        # (pre-fix every ping raised TypeError here, so ARP priming never ran)
        list(ex.map(lambda a: ping(str(a)), net.hosts()))
    # multi-homed machines keep ARP entries for other subnets — keep only this one
    return [(ip, mac) for ip, mac in _arp_table() if ipaddress.ip_address(ip) in net]


def _mdns_names(iface: str | None, seconds: float = 3.0) -> dict[str, str]:
    """Passive mDNS listen (plus one active query) — returns ip -> hostname."""
    try:
        from scapy.all import DNS, DNSQR, Ether, IP, UDP, send, sniff
    except ImportError:
        return {}
    names: dict[str, set[str]] = {}

    def cb(pkt):
        try:
            if not (pkt.haslayer(IP) and pkt.haslayer(DNS)):
                return
            dns = pkt[DNS]
            if dns.qr != 1:
                return
            src = pkt[IP].src
            for rr in pkt[DNSRR]:
                if getattr(rr, "type", None) not in (2, 5, 6, 12):  # A/CNAME/SRV/PTR
                    continue
                nm = str(rr.rrname).decode("utf-8", "ignore").rstrip(".")
                if nm and "." in nm:
                    names.setdefault(src, set()).add(nm)
        except Exception as e:
            _probe_warn(e, 'in cb')

    try:
        # active query so quiet devices answer during our listen window
        send(Ether(dst="33:33:00:251:00:251") / IP(dst="224.0.0.251", ttl=255) /
             UDP(dport=5353) / DNS(id=0, qr=0, qd=DNSQR(qname="*._services._dns-sd._udp.local.")),
             iface=iface, verbose=0)
        sniff(iface=iface, filter="udp port 5353", prn=cb, timeout=seconds, store=0)
    except Exception as e:
        _probe_warn(e, 'in cb')
    return {ip: sorted(v)[0] for ip, v in names.items()}


# ----------------------------------------------------------------------- scan

def scan(subnet: str | None = None, want_mdns: bool = True, timeout: float = 2.0) -> dict:
    """One sweep of the local network. Returns {network, backend, duration_s,
    scanned, devices:[{mac, ip, ips[], vendor, device_guess, hostname, online}]}.
    """
    t0 = time.time()
    net: ipaddress.IPv4Network | None = None
    iface: str | None = None
    if subnet and subnet.strip():
        net = ipaddress.ip_network(subnet.strip(), strict=False)
        if net.num_addresses > 65_536:
            # B13: a /16-or-larger sweep takes hours, floods the LAN with ARP/pings
            # and exhausts the threadpool — this scanner is for local subnets only.
            raise ValueError(
                f"subnet too large ({net.num_addresses:,} addresses) — "
                f"use a /16 or smaller (e.g. 192.168.1.0/24)")

    used_scapy = False
    if has_scapy():
        try:
            from scapy.all import ARP, Ether, conf, srp
            iface = str(conf.iface)
            if net is None:
                try:
                    from scapy.arch import get_if_addresses
                    for fam, addr, mask in get_if_addresses(iface):
                        if fam == socket.AF_INET and addr:
                            net = ipaddress.ip_network(f"{addr}/{mask}", strict=False)
                            break
                except Exception as e:
                    _probe_warn(e, 'in scan')
            if net is None:
                try:
                    ip = conf.get_if_addr(iface)
                    net = ipaddress.ip_network(f"{ip}/24", strict=False)
                except Exception as e:
                    _probe_warn(e, 'in scan')
            if net is None:
                net = detect_network()
            # one-shot probe: proves raw sockets work (Windows without Npcap throws here)
            first = next(net.hosts(), None)
            if first is not None:
                srp(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=str(first)), timeout=1,
                    retx=0, verbose=0, iface=iface)
            used_scapy = True
        except Exception:
            used_scapy = False  # raw sockets unavailable — stdlib path below
    if net is None:
        net = detect_network()

    mdns: dict[str, str] = {}
    ssdp: dict[str, list[str]] = {}  # Round 55 batch 1 item 5: mDNS/SSDP service inventory
    if want_mdns and used_scapy and iface:
        mdns = _mdns_names(iface)
        ssdp = _ssdp_services(iface, seconds=2.0)  # passive listen, short window

    found = _sweep_scapy(net, iface, timeout) if used_scapy else _sweep_stdlib(net)
    backend = ("scapy — ARP sweep" + (" + mDNS" if want_mdns and used_scapy else "")
               if used_scapy else "stdlib — ping + ARP table (install scapy for ARP-level sweeps)")

    by_mac: dict[str, set[str]] = {}
    for ip, mac in found:
        m = (mac or "").replace("-", ":").lower()
        if not re.fullmatch(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}", m) or m == "00:00:00:00:00:00":
            continue
        by_mac.setdefault(m, set()).add(ip)

    devices = []
    for mac in sorted(by_mac):
        ips = sorted(by_mac[mac], key=lambda x: ipaddress.ip_address(x))
        vendor = oui_vendor(mac)
        hostname = next((mdns[ip] for ip in ips if mdns.get(ip)), "")
        # Round 55 batch 1 item 5: collect SSDP services for this device
        device_services = []
        for ip in ips:
            if ip in ssdp:
                device_services.extend(ssdp[ip])
        devices.append({"mac": mac, "ip": ips[0], "ips": ips, "vendor": vendor,
                        "device_guess": guess_device(vendor), "hostname": hostname, "online": True,
                        "services": sorted(set(device_services))})  # dedupe + sort
    return {"network": str(net), "backend": backend, "duration_s": round(time.time() - t0, 1),
            "scanned": sum(1 for _ in net.hosts()), "devices": devices}


def _ssdp_services(iface: str | None, seconds: float = 3.0) -> dict[str, list[str]]:
    """Passive SSDP listen — returns ip -> [service names].
    
    SSDP (Simple Service Discovery Protocol) is used by UPnP devices to advertise
    their services (AirPlay, Chromecast, printers, smart home devices, etc.).
    This listens on UDP port 1900 for multicast responses and extracts the SERVER
    and ST (search target) headers to identify what each device is advertising.
    """
    try:
        from scapy.all import IP, UDP, sniff
    except ImportError:
        return {}
    
    services: dict[str, set[str]] = {}
    
    def cb(pkt):
        try:
            if not (pkt.haslayer(IP) and pkt.haslayer(UDP)):
                return
            udp = pkt[UDP]
            if udp.dport != 1900 and udp.sport != 1900:
                return
            src = pkt[IP].src
            # Parse the payload (SSDP is text-based, like HTTP)
            payload = bytes(udp.payload).decode("utf-8", "ignore")
            # Extract SERVER header (e.g., "Linux/3.18.12, UPnP/1.0, Portable SDK for UPnP devices/1.6.19")
            for line in payload.split("\r\n"):
                if line.upper().startswith("SERVER:"):
                    server = line.split(":", 1)[1].strip()
                    # Extract the most specific part (e.g., "Portable SDK for UPnP devices")
                    parts = [p.strip() for p in server.split(",")]
                    if len(parts) > 2:
                        services.setdefault(src, set()).add(parts[2])
                    else:
                        services.setdefault(src, set()).add(server)
                elif line.upper().startswith("ST:"):
                    # Search Target (e.g., "urn:schemas-upnp-org:device:MediaServer:1")
                    st = line.split(":", 1)[1].strip()
                    # Extract the device type (e.g., "MediaServer")
                    if "device:" in st:
                        device_type = st.split("device:")[-1].split(":")[0]
                        if device_type:
                            services.setdefault(src, set()).add(device_type)
        except Exception as e:
            _probe_warn(e, 'in ssdp cb')
    
    try:
        sniff(iface=iface, filter="udp port 1900", prn=cb, timeout=seconds, store=0)
    except Exception as e:
        _probe_warn(e, 'in ssdp sniff')
    
    return {ip: sorted(v) for ip, v in services.items()}
