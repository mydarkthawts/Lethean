"""Local-device network information — cross-platform, no external calls.

E12 (v0.4.21): the "This device" card. Everything here is gathered LOCALLY
from the OS's own tools; nothing leaves the machine except the explicitly
opt-in public-egress-IP button (server.py, /api/network/public-ip).

Platform strategy (owner requirement: Windows 10/11, Linux, macOS Intel+ARM,
BSDs — open source only, no proprietary dependencies):
  * Linux   — `ip -j` (iproute2, GPL), `ss` (iproute2), resolvectl or
              /etc/resolv.conf, nmcli/iwgetid for SSID, ufw/firewalld/nft.
  * Windows — `ipconfig /all`, `netsh`, `net config workstation`,
              `netstat -ano` + `tasklist` (all built-in, ship with the OS).
  * macOS   — `ifconfig`, `netstat -rn`, `scutil`, `networksetup`,
              `lsof`, socketfilterfw (all part of macOS itself).
  * BSD     — `ifconfig`, `netstat -rn`, /etc/resolv.conf, `sockstat -l`
              (FreeBSD/OpenBSD/NetBSD all ship sockstat), pfctl (needs root
              -> degrades to a note).
Every probe degrades gracefully: a missing tool becomes a human-readable
note in `notes`, never an exception. Parse helpers are pure functions so the
regression suite can test them without touching the live OS.

Elevation: some data (other users' process names on Linux/mac/BSD, PF state
on BSD) needs root. The app NEVER requires it — it reports what it can and
flags the gap. The server offers a narrow elevation path (pkexec/doas/
osascript/UAC) that runs `python -m lethean.elevate TOKEN PORT`: a fixed
probe that POSTs results back to the local server with a one-shot token.
No shell interpolation, no user input in the elevated command.
"""
from __future__ import annotations

import csv
import io
import ipaddress
import json
import re
import shutil
import socket
import subprocess
import sys

_NOT_FOUND = object()


def _run(cmd: list[str], timeout: float = 6.0) -> str | None:
    """Run a fixed argv list (never a shell string), return stdout or None.
    Missing binary / timeout / non-zero exit all degrade to None."""
    if not shutil.which(cmd[0]):
        return None
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.stdout if r.returncode == 0 else None
    except Exception:  # noqa: BLE001 — best-effort probes
        return None


def _run_any(cmds: list[list[str]], timeout: float = 6.0) -> str | None:
    for c in cmds:
        out = _run(c, timeout)
        if out:
            return out
    return None


# --------------------------------------------------------------------------- pure helpers

_KNOWN_PUBLIC_DNS = {
    "1.1.1.1", "1.0.0.1",           # Cloudflare
    "8.8.8.8", "8.8.4.4",           # Google
    "9.9.9.9", "149.112.112.112",   # Quad9
    "208.67.222.222", "208.67.220.220",  # OpenDNS
    "4.2.2.1", "4.2.2.2",           # Level3/Lumen
}
_STUB_RESOLVERS = {"127.0.0.53", "127.0.0.1", "::1", "fe80::53"}


def classify_dns(ip: str, gateways: list[str]) -> str:
    """Label a resolver without any lookups: stub / public / router-assigned / other."""
    ip = (ip or "").strip().lower()
    if ip in _STUB_RESOLVERS:
        return "stub"
    if ip in _KNOWN_PUBLIC_DNS:
        return "public"
    if ip and ip in {g.strip().lower() for g in gateways}:
        return "router"
    return "other"


def mac_is_randomized(mac: str) -> bool:
    """Locally-administered bit (0x02 of the first octet) = private/randomized MAC
    (iOS/Android private address, Windows random hardware addresses, MAC clone)."""
    m = re.match(r"^([0-9a-fA-F]{2})", (mac or "").strip())
    if not m:
        return False
    return bool(int(m.group(1), 16) & 0x02)


def port_scope(laddr: str) -> str:
    """'local' (loopback — only this machine) vs 'lan' (reachable from the network)."""
    a = (laddr or "").strip()
    host = a.rsplit(":", 1)[0] if ":" in a else a
    host = host.strip("[]")
    if host.startswith("127.") or host == "::1" or host == "localhost":
        return "local"
    return "lan"


def parse_ss_ltnp(text: str, proto: str = "tcp") -> list[dict]:
    """`ss -ltnp` / `ss -lunp` (Linux) -> [{proto, laddr, lport, process, limited}].

    Two ss output shapes exist: with -t/-u alone there is NO Netid column
    (header starts at "State"), so the proto comes from the flag we passed;
    with both (-ltun) a Netid column appears and names the proto per row.
    'limited' marks rows whose process name we could not read (not root)."""
    out: list[dict] = []
    lines = (text or "").splitlines()
    if not lines:
        return out
    header = lines[0].lower()
    has_netid = "netid" in header
    for line in lines[1:]:
        parts = line.split()
        if len(parts) < 4:
            continue
        # State is parts[0] (no-Netid) or parts[1] (Netid shape)
        state = parts[0] if parts[0].isupper() else (parts[1] if len(parts) > 1 else "")
        if not state.startswith("LISTEN"):
            continue
        row_proto = proto
        if has_netid:
            row_proto = parts[0].lower()
        # no-Netid shape: State Recv-Q Send-Q LOCAL PEER [Process]  -> local = parts[3]
        # Netid shape:     Netid State Recv-Q Send-Q LOCAL PEER [Process] -> local = parts[4]
        idx = 4 if has_netid else 3
        laddr = parts[idx] if len(parts) > idx else ""
        if ":" not in laddr:
            continue
        m = re.search(r'\(\("([^"]+)",pid=(\d+)', line)
        process = f"{m.group(1)} ({m.group(2)})" if m else ""
        _host, _, port = laddr.rpartition(":")
        out.append({"proto": row_proto, "laddr": laddr, "lport": port,
                    "process": process, "limited": not process})
    return out


def parse_netstat_ano(text: str) -> list[dict]:
    """Windows `netstat -ano` -> listening rows with PID (process filled by caller)."""
    out: list[dict] = []
    for line in (text or "").splitlines():
        parts = line.split()
        if len(parts) < 5 or parts[0] not in ("TCP", "UDP"):
            continue
        if parts[0] == "TCP" and parts[3].upper() != "LISTENING":
            continue
        if parts[0] == "UDP" and parts[3].upper() not in ("", "*:*"):
            # UDP rows have no state column; netstat prints 4 columns for UDP
            if len(parts) < 4:
                continue
        proto = parts[0].lower()
        laddr = parts[1]
        pid = parts[-1]
        if not pid.isdigit():
            continue
        host, _, port = laddr.rpartition(":")
        out.append({"proto": proto, "laddr": laddr, "lport": port,
                    "process": "", "pid": pid, "limited": False})
    return out


def parse_netstat_an(text: str) -> list[dict]:
    """mac/BSD `netstat -an` fallback (no process info at all).
    Handles both "*.22"/"192.168.1.1.22" dotted-port and "0.0.0.0:22" colon forms."""
    out: list[dict] = []
    for line in (text or "").splitlines():
        parts = line.split()
        if len(parts) < 4 or not parts[0].startswith(("tcp", "udp")):
            continue
        if parts[0].startswith("tcp") and "LISTEN" not in line.upper():
            continue
        laddr = parts[3]
        proto = parts[0].split(".")[0].lower()
        # dotted-quad port form: last dot separates the port
        if ":" not in laddr:
            host, dot, port = laddr.rpartition(".")
            if not dot or not port.isdigit():
                continue
            laddr = f"{host}:{port}"
        else:
            _host, _, port = laddr.rpartition(":")
            if not port.isdigit():
                continue
        out.append({"proto": proto, "laddr": laddr, "lport": port,
                    "process": "", "limited": True})
    return out


def parse_lsof_listen(text: str) -> list[dict]:
    """macOS `lsof -nP -iTCP -sTCP:LISTEN` (and -iUDP) -> ports with command names."""
    out: list[dict] = []
    for line in (text or "").splitlines()[1:]:
        parts = line.split(None, 9)
        if len(parts) < 2:
            continue
        cmd, pid = parts[0], parts[1]
        node = parts[8] if len(parts) > 8 else ""
        m = re.search(r"([\d.]+|\[[0-9a-fA-F:]+\]|[*]):(\d+)", node)
        if not m:
            continue
        proto = "udp" if "UDP" in line.upper() else "tcp"
        out.append({"proto": proto, "laddr": f"{m.group(1)}:{m.group(2)}",
                    "lport": m.group(2), "process": f"{cmd} ({pid})", "limited": False})
    return out


def parse_sockstat(text: str) -> list[dict]:
    """BSD `sockstat -l` -> USER COMMAND PID FD PROTO LOCAL FOREIGN."""
    out: list[dict] = []
    for line in (text or "").splitlines()[1:]:
        parts = line.split()
        if len(parts) < 7:
            continue
        user, cmd, pid, _fd, proto = parts[0], parts[1], parts[2], parts[3], parts[4]
        local = parts[5]
        proto = proto.replace("4", "").replace("6", "").lower()
        host, _, port = local.rpartition(":")
        out.append({"proto": proto, "laddr": f"{host}:{port}", "lport": port,
                    "process": f"{cmd} ({pid})", "limited": False})
    return out


def parse_ipconfig_all(text: str) -> dict:
    """Windows `ipconfig /all` -> {adapters:[{name, mac, ipv4, mask, gw, dns[], dhcp}], ipv6[]}"""
    adapters: list[dict] = []
    ipv6: list[str] = []
    cur: dict | None = None
    last_key = ""
    for line in (text or "").splitlines():
        if not line.strip() or line.strip().startswith("Windows IP"):
            continue
        if not line.startswith(" ") and ":" in line and cur is not None:
            adapters.append(cur); cur = None
        if cur is None:
            cur = {"name": line.strip().rstrip(":"), "mac": "", "ipv4": "", "mask": "",
                   "gw": "", "dns": [], "dhcp": ""}
        low = line.lower()
        if ":" not in line:
            # continuation line — ipconfig /all lists extra DNS servers on
            # bare indented lines under the "DNS Servers" key
            v = line.strip()
            if v and last_key == "dns":
                cur["dns"].append(v)
            continue
        val = line.split(":", 1)[-1].strip()
        last_key = ""
        if "physical address" in low:
            cur["mac"] = val.replace("-", ":").upper()
        elif "ipv4 address" in low and "temporary" not in low:
            cur["ipv4"] = val.split("(")[0].strip()
        elif "subnet mask" in low:
            cur["mask"] = val
        elif "default gateway" in low:
            g = val.split(",")[0].strip()
            if g and cur["gw"] == "":
                cur["gw"] = g
        elif "dns servers" in low:
            cur["dns"] += [x.strip() for x in val.split(",") if x.strip()]
            last_key = "dns"
        elif "dhcp enabled" in low:
            cur["dhcp"] = val
        elif "ipv6 address" in low or "temporary ipv6" in low:
            v = val.split("(")[0].strip()
            if v and not v.lower().startswith(("fe80", "::1")):
                ipv6.append(v)
    if cur:
        adapters.append(cur)
    return {"adapters": [a for a in adapters if a["ipv4"] or a["name"]], "ipv6": ipv6}


def parse_netsh_wlan(text: str) -> dict:
    """`netsh wlan show interfaces` -> {ssid, state, security} (best effort)."""
    out = {"ssid": "", "state": "", "security": ""}
    for line in (text or "").splitlines():
        if ":" not in line:
            continue
        k, _, v = line.partition(":")
        k, v = k.strip().lower(), v.strip()
        if k == "ssid":
            out["ssid"] = v
        elif k == "state":
            out["state"] = v
        elif "authentication" in k:
            out["security"] = v
    # no wireless interface at all -> empty dict (UI shows "not available")
    return out if (out["ssid"] or out["state"]) else {}


def parse_net_config_workstation(text: str) -> dict:
    """`net config workstation` -> {computer, workgroup, user}.

    Real output has NO colons — key and value are separated by 2+ spaces:
        Computer name                            \\PC-1
        User name                                    JANE
        Computer domain                            WORKGROUP
    Domain-joined machines show the domain under "Computer domain"; the UI
    labels the field "Workgroup" either way (best effort, honest label)."""
    out = {"computer": "", "workgroup": "", "user": ""}
    for line in (text or "").splitlines():
        low = line.lower()
        parts = re.split(r"\s{2,}", line.strip(), maxsplit=1)
        if len(parts) < 2:
            continue
        key, val = parts[0].lower(), parts[1].strip().lstrip("\\")
        if "computer name" in low:
            out["computer"] = val
        elif "domain" in low:
            out["workgroup"] = val
        elif "user name" in low:
            out["user"] = val
    return out


def parse_tasklist_csv(text: str) -> dict:
    """`tasklist /fo csv /nh` -> {pid: name}."""
    out: dict[str, str] = {}
    try:
        for row in csv.reader(io.StringIO(text or "")):
            if len(row) >= 2:
                out[row[1].strip()] = row[0].strip()
    except Exception:  # noqa: BLE001
        pass
    return out


def parse_ifconfig(text: str) -> list[dict]:
    """mac/BSD `ifconfig` -> [{name, mac, addrs:[{ip, prefixlen|netmask, family}], state}]"""
    out: list[dict] = []
    cur: dict | None = None
    for line in (text or "").splitlines():
        if line and not line[0].isspace():
            name = line.split(":")[0].strip()
            cur = {"name": name, "mac": "", "addrs": [], "state": ""}
            out.append(cur)
            continue
        if cur is None:
            continue
        low = line.lower()
        m = re.search(r"ether\s+([0-9a-f:]{17})", low)
        if m:
            cur["mac"] = m.group(1)
        m = re.search(r"inet\s+(?:addr:\s*)?(\d[\d.]*)\s*(?:netmask\s+(?:0x[0-9a-f]+|([\d.]+)))?", line, re.I)
        if m:
            ip = m.group(1)
            mask = m.group(2) or ""
            cur["addrs"].append({"ip": ip, "netmask": mask, "family": "inet"})
        m = re.search(r"inet6\s+([0-9a-fA-F:]+)", line)
        if m:
            cur["addrs"].append({"ip": m.group(1), "netmask": "", "family": "inet6"})
        if "status: active" in low:
            cur["state"] = "up"
        elif "status:" in low:
            cur["state"] = "down"
    return out


def parse_netstat_rn_default(text: str) -> list[str]:
    """`netstat -rn` (mac/BSD) default-route gateway(s)."""
    gws: list[str] = []
    for line in (text or "").splitlines():
        parts = line.split()
        if not parts:
            continue
        if parts[0] == "default":
            for p in parts[1:4]:
                if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", p):
                    gws.append(p)
                    break
    return gws


def parse_resolv_conf(text: str) -> list[str]:
    out: list[str] = []
    for line in (text or "").splitlines():
        line = line.strip()
        if line.startswith("nameserver"):
            ip = line.split()[-1]
            if ip not in out:
                out.append(ip)
    return out


def parse_scutil_dns(text: str) -> list[str]:
    out: list[str] = []
    for line in (text or "").splitlines():
        m = re.match(r"\s*nameserver\[\d+\]\s*:\s*(\S+)", line)
        if m and m.group(1) not in out:
            out.append(m.group(1))
    return out


# --------------------------------------------------------------------------- collectors

def _hostname_info() -> dict:
    try:
        hn = socket.gethostname()
    except Exception:  # noqa: BLE001
        hn = ""
    fqdn = ""
    try:
        fqdn = socket.getfqdn()
    except Exception:  # noqa: BLE001
        pass
    return {"hostname": hn, "fqdn": fqdn if fqdn and fqdn != hn else ""}


def _linux_devices(notes: list[str]) -> tuple[list[dict], list[str], list[str], list[dict]]:
    """-> (interfaces, gateways, dns, ports). Linux via iproute2 + ss."""
    ifaces: list[dict] = []
    gws: list[str] = []
    dns: list[str] = []
    ports: list[dict] = []

    links = {}
    raw = _run(["ip", "-j", "link"])
    if raw:
        try:
            for i in json.loads(raw):
                links[i.get("ifname", "")] = {"mac": i.get("address", ""),
                                              "mtu": i.get("mtu"),
                                              "state": "up" if "UP" in (i.get("flags") or []) else "down"}
        except ValueError:
            notes.append("ip -j link output could not be parsed")
    raw = _run(["ip", "-j", "addr"])
    if raw:
        try:
            for i in json.loads(raw):
                name = i.get("ifname", "")
                meta = links.get(name, {})
                addrs = []
                for a in i.get("addr_info", []):
                    addrs.append({"ip": a.get("local", ""), "prefixlen": a.get("prefixlen"),
                                  "family": a.get("family", ""), "scope": a.get("scope", ""),
                                  "temporary": "temporary" in (a.get("flags") or [])})
                ifaces.append({"name": name, "mac": meta.get("mac", ""), "mtu": meta.get("mtu"),
                               "state": meta.get("state", ""), "addrs": addrs})
        except ValueError:
            notes.append("ip -j addr output could not be parsed")
    else:
        notes.append("`ip` command not available — interface details limited")

    raw = _run(["ip", "route", "show", "default"])
    if raw:
        for line in raw.splitlines():
            m = re.search(r"default via (\d[\d.]*)", line)
            if m and m.group(1) not in gws:
                gws.append(m.group(1))

    raw = _run(["resolvectl", "dns"])
    if raw:
        for line in raw.splitlines():
            m = re.findall(r"(\d[\d.]*)\s*$|:\s*(\d[\d.]*)", line)
            for tup in m:
                for ip in tup:
                    if ip and ip not in dns:
                        dns.append(ip)
    if not dns:
        try:
            dns = parse_resolv_conf(open("/etc/resolv.conf", encoding="ascii", errors="replace").read())
        except OSError:
            pass
    if not dns:
        notes.append("no DNS servers found (resolvectl or /etc/resolv.conf)")

    raw = _run(["ss", "-ltnp"])
    if raw:
        ports = parse_ss_ltnp(raw, "tcp")
        raw_u = _run(["ss", "-lunp"])
        if raw_u:
            ports += parse_ss_ltnp(raw_u, "udp")
    else:
        raw = _run(["netstat", "-ltnup"]) or _run(["netstat", "-ltnp"])
        if raw:
            ports = parse_netstat_an(raw)
        else:
            notes.append("`ss`/`netstat` not available — listening-port list incomplete")
    return ifaces, gws, dns, ports


def _win_devices(notes: list[str]) -> tuple[list[dict], list[str], list[str], list[dict], dict]:
    """-> (interfaces, gateways, dns, ports, extra) via built-in Windows tools."""
    ifaces: list[dict] = []
    gws: list[str] = []
    dns: list[str] = []
    ports: list[dict] = []
    extra: dict = {}
    raw = _run(["ipconfig", "/all"])
    if raw:
        parsed = parse_ipconfig_all(raw)
        extra["ipv6"] = parsed["ipv6"]
        for a in parsed["adapters"]:
            ifaces.append({"name": a["name"], "mac": a["mac"], "mtu": None,
                           "state": "up" if a["ipv4"] else "down",
                           "addrs": ([{"ip": a["ipv4"], "netmask": a["mask"], "family": "inet"}]
                                     if a["ipv4"] else [])})
            if a["gw"] and a["gw"] not in gws:
                gws.append(a["gw"])
            for d in a["dns"]:
                if d not in dns:
                    dns.append(d)
    else:
        notes.append("`ipconfig /all` unavailable — adapter details limited")
    raw = _run(["netstat", "-ano"])
    if raw:
        rows = parse_netstat_ano(raw)
        names = parse_tasklist_csv(_run(["tasklist", "/fo", "csv", "/nh"]) or "")
        for r in rows:
            r["process"] = f"{names.get(r.get('pid',''), '?')} ({r.get('pid','')})"
            r.pop("pid", None)
        ports = rows
    else:
        notes.append("`netstat -ano` unavailable — listening-port list incomplete")
    return ifaces, gws, dns, ports, extra


def _mac_devices(notes: list[str]) -> tuple[list[dict], list[str], list[str], list[dict], list[str]]:
    """-> (interfaces, gateways, dns, ports, ipv6) via macOS built-ins."""
    ifaces: list[dict] = []
    gws: list[str] = []
    dns: list[str] = []
    ports: list[dict] = []
    ipv6: list[str] = []
    raw = _run(["ifconfig", "-a"])
    if raw:
        for i in parse_ifconfig(raw):
            addrs = i["addrs"]
            ifaces.append({"name": i["name"], "mac": i["mac"], "mtu": None,
                           "state": i["state"] or "up", "addrs": addrs})
            ipv6 += [a["ip"] for a in addrs if a["family"] == "inet6"
                     and not a["ip"].startswith(("fe80", "::1"))]
    else:
        notes.append("`ifconfig` unavailable — adapter details limited")
    raw = _run(["netstat", "-rn", "-f", "inet"]) or _run(["netstat", "-rn"])
    if raw:
        gws = parse_netstat_rn_default(raw)
    raw = _run(["scutil", "--dns"])
    if raw:
        dns = parse_scutil_dns(raw)
    if not dns:
        notes.append("no DNS servers found via scutil --dns")
    raw = _run(["lsof", "-nP", "-iTCP", "-sTCP:LISTEN"])
    if raw:
        ports = parse_lsof_listen(raw)
    else:
        notes.append("`lsof` unavailable or no listeners — port list incomplete")
    return ifaces, gws, dns, ports, ipv6


def _bsd_devices(notes: list[str]) -> tuple[list[dict], list[str], list[str], list[dict], list[str]]:
    """-> (interfaces, gateways, dns, ports, ipv6) via BSD built-ins."""
    ifaces: list[dict] = []
    gws: list[str] = []
    dns: list[str] = []
    ports: list[dict] = []
    ipv6: list[str] = []
    raw = _run(["ifconfig", "-a"])
    if raw:
        for i in parse_ifconfig(raw):
            addrs = i["addrs"]
            ifaces.append({"name": i["name"], "mac": i["mac"], "mtu": None,
                           "state": i["state"] or "up", "addrs": addrs})
            ipv6 += [a["ip"] for a in addrs if a["family"] == "inet6"
                     and not a["ip"].startswith(("fe80", "::1"))]
    else:
        notes.append("`ifconfig` unavailable — adapter details limited")
    raw = _run(["netstat", "-rn", "-f", "inet"]) or _run(["netstat", "-rn"])
    if raw:
        gws = parse_netstat_rn_default(raw)
    try:
        dns = parse_resolv_conf(open("/etc/resolv.conf", encoding="ascii", errors="replace").read())
    except OSError:
        notes.append("no /etc/resolv.conf readable")
    raw = _run(["sockstat", "-l"])
    if raw:
        ports = parse_sockstat(raw)
    else:
        notes.append("`sockstat` not available — falling back to `netstat -an` (no process names)")
        raw = _run(["netstat", "-an"])
        if raw:
            ports = parse_netstat_an(raw)
    return ifaces, gws, dns, ports, ipv6


# --------------------------------------------------------------------------- extras

def parse_iw_link(text: str) -> str:
    """`iw dev <iface> link` output -> connected SSID ('' when not associated).
    Pure function so the smoke/regression suites can pin it without an `iw`."""
    m = re.search(r"SSID:\s*(.+)", text or "")
    return m.group(1).strip() if m else ""


def _wifi_linux(notes: list[str]) -> dict:
    """Connected SSID on Linux, in order of how common the tool is:
      1) nmcli   — NetworkManager, on virtually every desktop distro
      2) iwgetid — iwd stack / minimal NetworkManager-less setups
      3) iw      — the bare cfg80211 tool; present wherever wifi exists at all
    Why query tools and never config files: the SSID lives in state that the
    network stack owns (NetworkManager state, wpa_supplicant, the driver). The
    files that hold it (/etc/wpa_supplicant/*, NM system-connections) also hold
    PSKs for EVERY saved network and usually need root — reading them would be
    both fragile across distros and a far bigger privacy exposure than a
    read-only utility call. Utilities are the supported, least-privilege door.
    """
    raw = _run(["nmcli", "-t", "-f", "active,ssid,security", "dev", "wifi"])
    if raw:
        for line in raw.splitlines():
            parts = line.split(":")
            if len(parts) >= 2 and parts[0] == "yes" and parts[1]:
                return {"ssid": parts[1], "security": parts[2] if len(parts) > 2 else ""}
    raw = _run(["iwgetid", "-r"])
    if raw and raw.strip():
        return {"ssid": raw.strip(), "security": ""}
    raw = _run(["iw", "dev"])
    if raw:
        ifaces = [ln.split()[1] for ln in raw.splitlines()
                  if ln.strip().startswith("Interface ") and len(ln.split()) > 1]
        for ifname in ifaces:
            ssid = parse_iw_link(_run(["iw", "dev", ifname, "link"]) or "")
            if ssid:
                return {"ssid": ssid, "security": ""}
        if ifaces:
            notes.append("Wi-Fi: wireless interface present but not connected (checked nmcli / iwgetid / iw)")
            return {}
    notes.append("Wi-Fi SSID: no Wi-Fi tool or interface found — needs NetworkManager (nmcli), "
                 "iwd (iwgetid/iw), or the machine is wired-only")
    return {}


def _wifi_win(notes: list[str]) -> dict:
    raw = _run(["netsh", "wlan", "show", "interfaces"])
    if raw:
        p = parse_netsh_wlan(raw)
        if p["ssid"]:
            return {"ssid": p["ssid"], "security": p["security"]}
        notes.append("Wi-Fi: no wireless interface reported")
    else:
        notes.append("Wi-Fi: `netsh wlan` unavailable")
    return {}


def _wifi_mac(notes: list[str]) -> dict:
    raw = _run(["networksetup", "-listallhardwareports"])
    if not raw:
        notes.append("Wi-Fi: `networksetup` unavailable")
        return {}
    dev = ""
    for line in raw.splitlines():
        if line.startswith("Device:"):
            dev = line.split(":", 1)[1].strip()
        if "Wi-Fi" in line:
            wifi_dev = dev
            raw2 = _run(["networksetup", "-getairportnetwork", wifi_dev])
            if raw2:
                m = re.search(r":\s*(.+)", raw2)
                if m and m.group(1).strip() and "not associated" not in m.group(1).lower():
                    return {"ssid": m.group(1).strip(), "security": ""}
            notes.append("Wi-Fi: not associated with a network")
            return {}
    notes.append("Wi-Fi: no Wi-Fi hardware port found")
    return {}


def _wifi_bsd(notes: list[str]) -> dict:
    notes.append("Wi-Fi SSID: no standard BSD tool — check your desktop environment's network applet")
    return {}


def _identity_win(notes: list[str]) -> dict:
    raw = _run(["net", "config", "workstation"])
    if raw:
        p = parse_net_config_workstation(raw)
        return {"computer": p["computer"], "workgroup": p["workgroup"], "user": p["user"]}
    notes.append("Workgroup/NetBIOS: `net config workstation` unavailable")
    return {}


def _identity_linux(notes: list[str]) -> dict:
    for cmd in (["testparm", "-s"], ["net", "conf", "list"]):
        raw = _run(cmd)
        if raw:
            out = {}
            for line in raw.splitlines():
                m = re.match(r"\s*(NetBIOS Name|Workgroup|netbios name|workgroup)\s*=\s*(\S+)", line, re.I)
                if m:
                    out[m.group(1).lower().replace(" ", "_")] = m.group(2)
            if out:
                return {"computer": out.get("netbios_name", ""), "workgroup": out.get("workgroup", ""),
                        "user": ""}
    notes.append("Workgroup/NetBIOS: Samba tools (testparm/net) not installed — skipped")
    return {}


def _identity_mac(notes: list[str]) -> dict:
    out = {"computer": "", "workgroup": "", "user": ""}
    raw = _run(["scutil", "--get", "ComputerName"])
    if raw:
        out["computer"] = raw.strip()
    notes.append("Workgroup: n/a on macOS (SMB peer groups only — set in Sharing preferences)")
    return out


def _identity_bsd(notes: list[str]) -> dict:
    notes.append("Workgroup/NetBIOS: not available on BSD — skipped")
    return {}


def _firewall_linux(notes: list[str]) -> str:
    raw = _run(["ufw", "status"])
    if raw:
        m = re.search(r"Status:\s*(active|inactive)", raw)
        if m:
            return f"ufw: {m.group(1)}"
    raw = _run(["firewall-cmd", "--state"])
    if raw:
        return f"firewalld: {raw.strip()}"
    raw = _run(["nft", "list", "ruleset"])
    if raw and raw.strip():
        return "nftables: rules present"
    notes.append("Firewall: no ufw/firewalld/nft found — status unknown")
    return ""


def _firewall_win(notes: list[str]) -> str:
    raw = _run(["netsh", "advfirewall", "show", "allprofiles", "state"])
    if raw:
        states = re.findall(r"State\s+([\w]+)", raw)
        if states:
            on = sum(1 for s in states if s.upper() == "ON")
            return f"Windows Defender Firewall: {on}/{len(states)} profiles ON"
    notes.append("Firewall: `netsh advfirewall` unavailable")
    return ""


def _firewall_mac(notes: list[str]) -> str:
    raw = _run(["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"])
    if raw:
        return "Application Firewall: " + ("enabled" if "enabled" in raw.lower() and "disabled" not in raw.lower() else "disabled")
    notes.append("Firewall: socketfilterfw unavailable")
    return ""


def _firewall_bsd(notes: list[str]) -> str:
    raw = _run(["pfctl", "-s", "info", "-f", "/dev/null"])
    # pfctl -s info needs root on most BSDs; try the plain form first
    raw = _run(["pfctl", "-s", "info"])
    if raw:
        m = re.search(r"Status:\s*(\w+)", raw)
        return f"pf: {m.group(1) if m else 'present'}"
    notes.append("Firewall: PF status needs elevation — use the elevate button (or `doas pfctl -s info`)")
    return ""


# --------------------------------------------------------------------------- orchestration

def this_device() -> dict:
    """Full local-device network picture. Never raises; gaps become notes."""
    notes: list[str] = []
    plat = sys.platform
    if plat == "win32":
        ifaces, gws, dns, ports, extra = _win_devices(notes)
        wifi = _wifi_win(notes)
        ident = _identity_win(notes)
        fw = _firewall_win(notes)
        ipv6 = extra.get("ipv6", [])
    elif plat == "darwin":
        ifaces, gws, dns, ports, ipv6 = _mac_devices(notes)
        wifi = _wifi_mac(notes)
        ident = _identity_mac(notes)
        fw = _firewall_mac(notes)
    elif _is_bsd():
        ifaces, gws, dns, ports, ipv6 = _bsd_devices(notes)
        wifi = _wifi_bsd(notes)
        ident = _identity_bsd(notes)
        fw = _firewall_bsd(notes)
    else:
        ifaces, gws, dns, ports, = _linux_devices(notes)[:4]
        ipv6 = [a["ip"] for i in ifaces for a in i["addrs"]
                if a.get("family") == "inet6" and not str(a.get("ip", "")).startswith(("fe80", "::1"))]
        wifi = _wifi_linux(notes)
        ident = _identity_linux(notes)
        fw = _firewall_linux(notes)

    # hide the all-zero loopback MAC row noise but keep lo itself (it matters)
    for i in ifaces:
        i["addrs"] = [a for a in i.get("addrs", []) if a.get("ip")]
    limited = any(p.get("limited") for p in ports) if ports else False
    dns_out = [{"ip": d, "kind": classify_dns(d, gws)} for d in dns]
    return {
        **_hostname_info(),
        "platform": plat,
        "interfaces": ifaces,
        "gateways": gws,
        "dns": dns_out,
        "wifi": wifi,
        "identity": ident,
        "firewall": fw,
        "ipv6": ipv6,
        "ports": ports,
        "ports_limited": limited,
        "notes": notes,
    }


def _is_bsd() -> bool:
    if sys.platform in ("win32", "darwin", "linux"):
        return False
    try:
        import platform
        s = platform.system().lower()
        return s in ("freebsd", "openbsd", "netbsd", "dragonflybsd")
    except Exception:  # noqa: BLE001
        return False


def default_gateways() -> list[str]:
    """Just the default-route gateway IPs (used by the gateway-MAC alarm)."""
    plat = sys.platform
    if plat == "win32":
        raw = _run(["ipconfig", "/all"])
        if raw:
            return [a["gw"] for a in parse_ipconfig_all(raw)["adapters"] if a["gw"]]
        return []
    if plat == "darwin" or _is_bsd():
        raw = _run(["netstat", "-rn", "-f", "inet"]) or _run(["netstat", "-rn"])
        return parse_netstat_rn_default(raw or "")
    raw = _run(["ip", "route", "show", "default"])
    if not raw:
        return []
    out: list[str] = []
    for line in raw.splitlines():
        m = re.search(r"default via (\d[\d.]*)", line)
        if m and m.group(1) not in out:
            out.append(m.group(1))
    return out


def ports_full() -> list[dict]:
    """Listening ports WITH every process name — run elevated (see elevate.py).
    Falls back to the unprivileged probe when the full tool is missing."""
    plat = sys.platform
    if plat == "win32":
        raw = _run(["netstat", "-ano"])
        if raw:
            rows = parse_netstat_ano(raw)
            names = parse_tasklist_csv(_run(["tasklist", "/fo", "csv", "/nh"]) or "")
            for r in rows:
                r["process"] = f"{names.get(r.get('pid',''), '?')} ({r.get('pid','')})"
                r.pop("pid", None)
            return rows
        return []
    if plat == "darwin":
        raw = _run(["lsof", "-nP", "-iTCP", "-sTCP:LISTEN"])
        raw2 = _run(["lsof", "-nP", "-iUDP"]) or ""
        return parse_lsof_listen((raw or "") + "\n" + raw2)
    if _is_bsd():
        raw = _run(["sockstat", "-l"])
        if raw:
            return parse_sockstat(raw)
        raw = _run(["netstat", "-an"])
        return parse_netstat_an(raw or "")
    raw = _run(["ss", "-ltnp"]) or _run(["netstat", "-ltnp"])
    return parse_ss_ltnp(raw or "")
