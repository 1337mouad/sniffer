"""Name resolution without sending anything: MAC vendors and names learned from the capture.

* **MAC vendors** come from the first 3 bytes of a MAC (the OUI). A few well-known ones
  are built in; ``sniffer oui update`` downloads the full IEEE registry (~35,000
  vendors) into your config folder, after which ``Intel_aa:bb:cc`` appears instead
  of ``00:1b:21:aa:bb:cc``.
* **Host names** are learned *passively* from DNS answers and DHCP requests inside the
  capture (see the DNS and DHCP dissectors). No lookups are ever sent.
"""

from __future__ import annotations

import csv
import functools
import os
import re
import tempfile
import urllib.request
from pathlib import Path

from sniffer.paths import config_dir

IEEE_OUI_URL = "https://standards-oui.ieee.org/oui/oui.csv"
OUI_FILE = "oui.csv"

# Prefixes we're sure about, so common cases work before the IEEE list is downloaded.
BUILTIN = {
    "000569": "VMware", "000c29": "VMware", "001c14": "VMware", "005056": "VMware",
    "080027": "VirtualBox", "0a0027": "VirtualBox",  # 0a:00:27 = VirtualBox host-only adapters
    "00155d": "Microsoft",  # Hyper-V
    "00163e": "Xensource", "525400": "QEMU",
    "b827eb": "RaspberryPi", "dca632": "RaspberryPi", "e45f01": "RaspberryPi",
    "00005e": "IANA",  # VRRP and friends
    "0180c2": "IEEE802.1",  # spanning tree, LLDP, ...
}


class VendorDatabase:
    def __init__(self, vendors: dict[str, str]):
        self.vendors = vendors  # "00 1b 21" as "001b21" -> short vendor name
        self._labels: dict[bytes, str] = {}  # the same few MACs come up over and over

    def __len__(self) -> int:
        return len(self.vendors)

    def lookup(self, mac) -> str | None:
        """The vendor of a MAC address (bytes, MacAddress or "aa:bb:cc:dd:ee:ff")."""
        raw = _mac_bytes(mac)
        return self.vendors.get(raw[:3].hex()) if raw else None

    def label(self, mac) -> str:
        """Wireshark-style name: ``Intel_aa:bb:cc``, ``Broadcast``, ``IPv4mcast_01:02:03``."""
        raw = _mac_bytes(mac)
        if raw is None:
            return str(mac)
        raw = bytes(raw)
        known = self._labels.get(raw)
        if known is None:
            if len(self._labels) > 65536:
                self._labels.clear()
            known = self._labels[raw] = self._label(raw)
        return known

    def _label(self, raw: bytes) -> str:
        tail = raw[3:].hex(":")
        if raw == b"\xff" * 6:
            return "Broadcast"
        if raw[:3] == b"\x01\x00\x5e":
            return f"IPv4mcast_{tail}"
        if raw[:2] == b"\x33\x33":
            return "IPv6mcast_" + raw[2:].hex(":")
        vendor = self.vendors.get(raw[:3].hex())
        return f"{vendor}_{tail}" if vendor else raw.hex(":")


def oui_path() -> Path:
    return config_dir() / OUI_FILE


@functools.cache
def vendors() -> VendorDatabase:
    """The built-in prefixes plus the IEEE list, if it has been downloaded (loaded once)."""
    table = dict(BUILTIN)
    path = oui_path()
    if path.exists():
        table.update(load_ieee_csv(path))
        table.update(BUILTIN)  # keep our clearer names for these few
    return VendorDatabase(table)


def load_ieee_csv(path) -> dict[str, str]:
    """Read IEEE's oui.csv (columns: Registry, Assignment, Organization Name, Address)."""
    table: dict[str, str] = {}
    with open(path, encoding="utf-8", errors="replace", newline="") as f:
        for row in csv.reader(f):
            if len(row) >= 3 and re.fullmatch(r"[0-9A-Fa-f]{6}", row[1].strip()):
                table[row[1].strip().lower()] = short_name(row[2])
    return table


def short_name(organization: str) -> str:
    """A compact vendor name from an organization name: "Intel Corporate" -> "Intel"."""
    first = re.split(r"[\s,]+", organization.strip(), maxsplit=1)[0] if organization.strip() else ""
    cleaned = re.sub(r"[^\w\-]", "", first)
    return cleaned[:12] or "Unknown"


def download_ieee(destination: Path | None = None, url: str = IEEE_OUI_URL) -> int:
    """Download the IEEE OUI registry; returns how many vendors it holds."""
    destination = destination or oui_path()
    destination.parent.mkdir(parents=True, exist_ok=True)
    request = urllib.request.Request(url, headers={"User-Agent": "sniffer-oui-update"})
    fd, temporary = tempfile.mkstemp(dir=destination.parent, suffix=".tmp")
    try:
        with urllib.request.urlopen(request, timeout=60) as response, os.fdopen(fd, "wb") as out:
            while chunk := response.read(1 << 16):
                out.write(chunk)
        count = len(load_ieee_csv(temporary))
        if count < 1000:
            raise ValueError(f"the downloaded list has only {count} vendors; keeping the old one")
        os.replace(temporary, destination)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise
    vendors.cache_clear()
    return count


def _mac_bytes(mac) -> bytes | None:
    if isinstance(mac, (bytes, bytearray)):
        return bytes(mac) if len(mac) == 6 else None
    digits = re.sub(r"[:.\-]", "", str(mac))
    if len(digits) != 12 or not re.fullmatch(r"[0-9A-Fa-f]{12}", digits):
        return None
    return bytes.fromhex(digits)


def learn_name(names: dict[str, str], address, name: str) -> None:
    """Remember a host name for an address (the latest answer wins)."""
    if name and name != "<Root>":
        names[str(address)] = name
