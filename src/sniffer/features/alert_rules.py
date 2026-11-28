"""Built-in alert rules: port scans and LAN sweeps, ARP spoofing, passwords sent in
cleartext, and first contact with a domain you haven't marked as known.

Thresholds live in each rule's ``settings`` (editable in the window, saved with the rest
of the alert configuration). Known domains are kept in ``%APPDATA%\\sniffer\\known_domains.txt``.
"""

from __future__ import annotations

from pathlib import Path

from sniffer.api import add_alert
from sniffer.features.common import addresses, base_domain, is_domain, is_local, ports
from sniffer.paths import profile_dir

KNOWN_DOMAINS_FILE = "known_domains.txt"
CLEARTEXT_PORTS = {21: "FTP", 23: "Telnet", 25: "SMTP", 110: "POP3", 143: "IMAP", 587: "SMTP"}
FORM_SECRETS = (b"password=", b"passwd=", b"pwd=", b"pass=", b'"password"', b"secret=")


# --- scans -------------------------------------------------------------------------------------


def _recent(seen: dict, now: int, window_ns: float) -> int:
    """Drop entries older than the window; return how many are left."""
    stale = [k for k, t in seen.items() if now - t > window_ns]
    for k in stale:
        del seen[k]
    return len(seen)


def port_scan(d, state):
    """One host probing many ports of another (TCP SYNs, or UDP to service ports)."""
    src, dst = addresses(d)
    if src is None:
        return None
    sport, dport = ports(d)
    flags = d.value("tcp.flags")
    if flags is not None:
        probe = flags & 0x12 == 0x02  # SYN without ACK: opening a connection
    else:
        probe = dport is not None and sport is not None and dport < 1024 <= sport
    if not probe:
        return None
    settings = state["settings"]
    now = d.frame.timestamp_ns
    seen = state.setdefault("pairs", {}).setdefault((src, dst), {})
    seen[dport] = now
    if len(seen) < settings["ports"]:
        return None
    count = _recent(seen, now, settings["window"] * 1e9)
    if count >= settings["ports"]:
        return (f"Port scan: {src} probed {count} ports of {dst} within "
                f"{settings['window']:g} s", ("scan", src, dst))
    return None


def lan_sweep(d, state):
    """One host probing many local hosts on the same port (or pinging them)."""
    src, dst = addresses(d)
    if src is None or not is_local(dst) or dst.is_multicast or str(dst).endswith(".255"):
        return None
    if d.value("icmp.type") == 8 or d.value("icmpv6.type") == 128:
        target = "ping"
    elif (d.value("tcp.flags") or 0) & 0x12 == 0x02:
        target = f"port {d.value('tcp.dstport')}"
    else:
        return None
    settings = state["settings"]
    now = d.frame.timestamp_ns
    seen = state.setdefault("sweeps", {}).setdefault((src, target), {})
    seen[dst] = now
    if len(seen) < settings["hosts"]:
        return None
    count = _recent(seen, now, settings["window"] * 1e9)
    if count >= settings["hosts"]:
        return (f"LAN sweep: {src} probed {count} hosts ({target}) within "
                f"{settings['window']:g} s", ("sweep", src, target))
    return None


# --- ARP spoofing --------------------------------------------------------------------------------


def arp_spoofing(d, state):
    """An IP address that suddenly answers from another MAC address."""
    address = d.value("arp.src.proto_ipv4")
    mac = d.value("arp.src.hw_mac")
    if address is None or mac is None or str(address) == "0.0.0.0":
        return None
    table = state.setdefault("macs", {})
    previous = table.get(address)
    table[address] = mac
    if previous is not None and previous != mac:
        return (f"ARP: {address} moved from {previous} to {mac} (possible ARP spoofing, or "
                "a device replaced)", ("arp", address, str(mac)))
    return None


# --- passwords in cleartext ----------------------------------------------------------------------


def cleartext_credentials(d, state):
    """Logins that anyone on the path can read: HTTP Basic, HTTP forms, FTP, Telnet,
    POP3, IMAP, SMTP AUTH (secrets are never put in the alert itself)."""
    credentials = d.value("http.authbasic")
    host = d.value("http.host") or ""
    if credentials:
        user = credentials.split(":", 1)[0]
        return (f"HTTP Basic login for '{user}' sent in cleartext to {host}", ("basic", host, user))
    if d.value("http.request.method") == "POST":
        body = d.value("http.file_data") or b""
        lowered = bytes(body[:8192]).lower()
        if any(secret in lowered for secret in FORM_SECRETS):
            where = f"{host}{d.value('http.request.uri') or ''}"
            return f"Password in an HTTP form sent in cleartext to {where}", ("form", where)
    payload = d.value("tcp.payload")
    port = d.value("tcp.dstport")
    if not payload or port not in CLEARTEXT_PORTS:
        return None
    _, server = addresses(d)
    service = CLEARTEXT_PORTS[port]
    line = bytes(payload[:200]).upper()
    if service == "Telnet":
        return (f"Telnet session to {server}: everything typed, passwords included, is "
                "cleartext", ("telnet", d.value("tcp.stream")))
    sent = (service in ("FTP", "POP3") and line.startswith((b"PASS ", b"APOP "))
            or service == "IMAP" and b" LOGIN " in line
            or service == "SMTP" and line.startswith((b"AUTH PLAIN", b"AUTH LOGIN")))
    if sent:
        return f"{service} password sent in cleartext to {server}", (service, server)
    return None


# --- first contact with a domain -----------------------------------------------------------------


def known_domains_path() -> Path:
    return profile_dir() / KNOWN_DOMAINS_FILE


def load_known_domains(path: Path | None = None) -> set[str]:
    try:
        lines = (path or known_domains_path()).read_text(encoding="utf-8").splitlines()
    except OSError:
        return set()
    return {line.strip().lower() for line in lines if line.strip() and not line.startswith("#")}


def learn_domains(domains, path: Path | None = None) -> int:
    """Add domains to the known list; returns how many were new."""
    path = path or known_domains_path()
    known = load_known_domains(path)
    new = sorted({base_domain(d) for d in domains} - known)
    if new:
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "a", encoding="utf-8") as out:
            if not known:
                out.write("# Domains sniffer won't alert about (one per line)\n")
            out.write("".join(f"{name}\n" for name in new))
    return len(new)


def domain_names(d) -> list[str]:
    """Names a packet contacts: DNS questions, TLS/QUIC server names, HTTP hosts."""
    names = []
    if d.value("dns.flags.response") is False:
        names += d.values("dns.qry.name")
    names += d.values("tls.handshake.extensions_server_name")
    host = d.value("http.host")
    if host:
        names.append(host.rsplit(":", 1)[0] if host.count(":") == 1 else host)
    return [n for n in names if isinstance(n, str) and is_domain(n)]


def new_domain(d, state):
    """The first time this capture contacts a domain that isn't on your known list."""
    if "known" not in state:
        state["known"] = load_known_domains()
    known, seen = state["known"], state.setdefault("seen", set())
    found = []
    for name in domain_names(d):
        base = base_domain(name)
        if base in known or base in seen:
            continue
        seen.add(base)
        detail = f" ({name.lower().rstrip('.')})" if name.lower().rstrip(".") != base else ""
        found.append((f"First contact with {base}{detail}", base))
    return found or None


add_alert("Port scan", func=port_scan, severity="warning", cooldown=300,
          settings={"ports": 20, "window": 10},
          description="One host probing many ports of another (TCP SYN or UDP)")
add_alert("LAN sweep", func=lan_sweep, severity="warning", cooldown=300,
          settings={"hosts": 30, "window": 10},
          description="One host probing many local hosts on one port, or pinging them")
add_alert("ARP spoofing", func=arp_spoofing, severity="critical", cooldown=60,
          description="An IP address answering from a different MAC address than before")
add_alert("Cleartext credentials", func=cleartext_credentials, severity="critical",
          cooldown=600, description="HTTP Basic, HTTP forms, FTP, Telnet, POP3, IMAP or SMTP "
          "logins that aren't encrypted")
add_alert("New domain", func=new_domain, severity="info", cooldown=86400,
          description="First contact with a domain that isn't on your known list "
          "(Alerts > Mark domains as known)")
