"""GeoIP and ASN: the country and network owner of public IP addresses, offline.

Databases are MaxMind DB files (``.mmdb``) in ``%APPDATA%\\sniffer\\geoip``: the free
DB-IP Lite ones (``sniffer geoip update`` downloads them; licensed CC BY 4.0, "IP
Geolocation by DB-IP"), or MaxMind GeoLite2 files if you have an account. A "country" or
"city" database gives countries, an "ASN" database gives network numbers and owners.

The IPv4/IPv6 layers then show, like Wireshark::

    [Destination GeoIP: United States, ASN 15169, Google LLC]

and filters can use ``ip.geoip.country``, ``ip.geoip.dst_country_iso``, ``ip.geoip.asnum``,
``ip.geoip.org`` (``ipv6.geoip.*`` for IPv6), ...
"""

from __future__ import annotations

import functools
import gzip
import struct
import urllib.request
from dataclasses import dataclass
from datetime import date
from ipaddress import ip_address
from pathlib import Path

from sniffer.core.fields import FieldType, field
from sniffer.paths import config_dir

METADATA_MARKER = b"\xab\xcd\xefMaxMind.com"
DBIP_URL = "https://download.db-ip.com/free/dbip-{kind}-lite-{year}-{month:02d}.mmdb.gz"
ATTRIBUTION = "IP Geolocation by DB-IP (https://db-ip.com), CC BY 4.0"


class MaxMindDB:
    """Reads a MaxMind DB file (format 2.0): a binary search tree over IP bits, leading to
    records in a typed data section."""

    def __init__(self, path):
        self.path = Path(path)
        self.data = self.path.read_bytes()
        start = self.data.rfind(METADATA_MARKER)
        if start < 0:
            raise ValueError(f"{self.path.name} is not a MaxMind DB file")
        self.data_start = 0  # metadata has no pointers
        self.metadata, _ = self._decode(start + len(METADATA_MARKER))
        self.node_count = self.metadata["node_count"]
        self.record_size = self.metadata["record_size"]
        self.ip_version = self.metadata["ip_version"]
        if self.record_size not in (24, 28, 32):
            raise ValueError(f"unsupported record size {self.record_size}")
        self.node_bytes = self.record_size // 4
        self.data_start = self.node_count * self.node_bytes + 16
        self.database_type = str(self.metadata.get("database_type", ""))
        self._ipv4_start = 0
        if self.ip_version == 6:  # IPv4 lives under ::/96
            node = 0
            for _ in range(96):
                if node >= self.node_count:
                    break
                node = self._record(node, 0)
            self._ipv4_start = node

    def lookup(self, address) -> dict | None:
        ip = ip_address(address)
        if ip.version == 6 and self.ip_version == 4:
            return None
        bits = ip.max_prefixlen
        number = int(ip)
        node = self._ipv4_start if ip.version == 4 else 0
        for i in range(bits):
            if node >= self.node_count:
                break
            node = self._record(node, (number >> (bits - 1 - i)) & 1)
        if node <= self.node_count:
            return None  # not in the database
        value, _ = self._decode(self.data_start + node - self.node_count - 16)
        return value if isinstance(value, dict) else None

    def _record(self, node: int, bit: int) -> int:
        data, base = self.data, node * self.node_bytes
        if self.record_size == 24:
            return int.from_bytes(data[base + 3 * bit : base + 3 * bit + 3])
        if self.record_size == 28:
            middle = data[base + 3]
            if bit == 0:
                return ((middle & 0xF0) << 20) | int.from_bytes(data[base : base + 3])
            return ((middle & 0x0F) << 24) | int.from_bytes(data[base + 4 : base + 7])
        return int.from_bytes(data[base + 4 * bit : base + 4 * bit + 4])

    def _decode(self, offset: int, depth: int = 0):
        if depth > 64:
            raise ValueError("MaxMind DB data nested too deeply")
        data = self.data
        control = data[offset]
        offset += 1
        kind = control >> 5
        if kind == 1:  # pointer into the data section
            size, low = (control >> 3) & 0x3, control & 0x7
            if size == 3:
                target = int.from_bytes(data[offset : offset + 4])
            else:
                following = int.from_bytes(data[offset : offset + size + 1])
                target = (low << (8 * (size + 1))) | following
                target += (0, 2048, 526336)[size]
            value, _ = self._decode(self.data_start + target, depth + 1)
            return value, offset + size + 1
        if kind == 0:  # extended type
            kind = 7 + data[offset]
            offset += 1
        size = control & 0x1F
        if size >= 29:
            extra = size - 28
            size = (29, 285, 65821)[extra - 1] + int.from_bytes(data[offset : offset + extra])
            offset += extra
        end = offset + size
        if kind == 2:
            return data[offset:end].decode("utf-8", "replace"), end
        if kind == 3:
            return struct.unpack(">d", data[offset : offset + 8])[0], offset + 8
        if kind == 4:
            return bytes(data[offset:end]), end
        if kind in (5, 6, 9, 10):
            return int.from_bytes(data[offset:end]), end
        if kind == 8:
            value = int.from_bytes(data[offset:end])
            return (value - (1 << 32) if size == 4 and value >= 1 << 31 else value), end
        if kind == 7:
            result = {}
            for _ in range(size):
                key, offset = self._decode(offset, depth + 1)
                result[key], offset = self._decode(offset, depth + 1)
            return result, offset
        if kind == 11:
            items = []
            for _ in range(size):
                item, offset = self._decode(offset, depth + 1)
                items.append(item)
            return items, offset
        if kind == 14:
            return bool(size), offset
        if kind == 15:
            return struct.unpack(">f", data[offset : offset + 4])[0], offset + 4
        raise ValueError(f"unknown MaxMind DB data type {kind}")


# --- the databases you have ---------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Location:
    country: str = ""  # "United States"
    country_iso: str = ""  # "US"
    asn: int = 0
    org: str = ""

    def __bool__(self) -> bool:
        return bool(self.country_iso or self.asn)

    def label(self) -> str:
        parts = [self.country or self.country_iso]
        if self.asn:
            parts.append(f"ASN {self.asn}")
        if self.org:
            parts.append(self.org)
        return ", ".join(p for p in parts if p)


def geoip_dir() -> Path:
    return config_dir() / "geoip"


class GeoDatabases:
    def __init__(self, folder: Path | None = None):
        self.countries: list[MaxMindDB] = []
        self.asns: list[MaxMindDB] = []
        self.errors: dict[str, str] = {}
        folder = folder or geoip_dir()
        for path in sorted(folder.glob("*.mmdb")) if folder.is_dir() else []:
            try:
                db = MaxMindDB(path)
            except (OSError, ValueError, KeyError) as exc:
                self.errors[path.name] = str(exc)
                continue
            (self.asns if "asn" in db.database_type.lower() else self.countries).append(db)

    def __bool__(self) -> bool:
        return bool(self.countries or self.asns)

    @functools.lru_cache(maxsize=65536)  # noqa: B019 - one long-lived instance
    def locate(self, address: str) -> Location:
        country = iso = org = ""
        asn = 0
        for db in self.countries:
            record = db.lookup(address)
            if record:
                place = record.get("country") or record.get("registered_country") or {}
                iso = place.get("iso_code", "")
                country = (place.get("names") or {}).get("en", "") or iso
                break
        for db in self.asns:
            record = db.lookup(address)
            if record:
                asn = record.get("autonomous_system_number", 0) or 0
                org = record.get("autonomous_system_organization", "") or ""
                break
        return Location(country, iso, asn, org)


_databases: GeoDatabases | None = None


def databases() -> GeoDatabases:
    global _databases
    if _databases is None:
        _databases = GeoDatabases()
    return _databases


def reload_databases() -> GeoDatabases:
    global _databases
    _databases = None
    _located.clear()
    return databases()


_NOWHERE = Location()
_located: dict = {}  # address object -> Location (the same addresses repeat)


def locate(address) -> Location:
    """Where a public address is (an empty Location for private ones or without databases)."""
    found = _located.get(address)
    if found is not None:
        return found
    dbs = databases()
    if not dbs:
        return _NOWHERE
    ip = address if hasattr(address, "is_global") else ip_address(str(address))
    found = dbs.locate(str(ip)) if ip.is_global else _NOWHERE
    if len(_located) > 65536:
        _located.clear()
    _located[address] = found
    return found


def download_dbip(folder: Path | None = None, *, today: date | None = None) -> list[Path]:
    """Download the free DB-IP Lite country and ASN databases (about 20 MB in all).
    The newest month is tried first, then the month before (published early each month)."""
    folder = folder or geoip_dir()
    folder.mkdir(parents=True, exist_ok=True)
    today = today or date.today()
    months = [(today.year, today.month)]
    months.append((today.year - 1, 12) if today.month == 1 else (today.year, today.month - 1))
    saved = []
    for kind in ("country", "asn"):
        last_error = None
        for year, month in months:
            url = DBIP_URL.format(kind=kind, year=year, month=month)
            request = urllib.request.Request(url, headers={"User-Agent": "sniffer"})
            try:
                with urllib.request.urlopen(request, timeout=120) as response:
                    packed = response.read()
            except OSError as exc:
                last_error = exc
                continue
            target = folder / f"dbip-{kind}-lite.mmdb"
            target.write_bytes(gzip.decompress(packed))
            MaxMindDB(target)  # check it reads
            saved.append(target)
            break
        else:
            raise OSError(f"couldn't download the DB-IP {kind} database: {last_error}")
    reload_databases()
    return saved


# --- in the IP layers ---------------------------------------------------------------------------


def _fields(prefix: str) -> dict:
    made = {}
    for side, title in (("src_", "Source "), ("dst_", "Destination "), ("", "")):
        made[side + "country"] = field(f"{prefix}.geoip.{side}country", f"{title}Country",
                                       FieldType.STRING)
        made[side + "country_iso"] = field(f"{prefix}.geoip.{side}country_iso",
                                           f"{title}Country ISO Code", FieldType.STRING)
        made[side + "asnum"] = field(f"{prefix}.geoip.{side}asnum", f"{title}AS Number")
        made[side + "org"] = field(f"{prefix}.geoip.{side}org", f"{title}AS Organization",
                                   FieldType.STRING)
    made["src_summary"] = field(f"{prefix}.geoip.src_summary", "Source GeoIP", FieldType.NONE)
    made["dst_summary"] = field(f"{prefix}.geoip.dst_summary", "Destination GeoIP",
                                FieldType.NONE)
    return made


FIELDS_BY_PREFIX = {"ip": _fields("ip"), "ipv6": _fields("ipv6")}


def annotate(node, prefix: str, source, destination) -> None:
    """Add the GeoIP items for a packet's addresses (nothing without databases)."""
    if _databases is not None and not _databases:
        return
    names = FIELDS_BY_PREFIX[prefix]
    for side, address, title in (("src_", source, "Source"), ("dst_", destination,
                                                               "Destination")):
        where = locate(address)
        if not where:
            continue
        item = node.add_generated(names[side + "summary"], None,
                                  label=f"{title} GeoIP: {where.label()}")
        for key, value in (("country", where.country), ("country_iso", where.country_iso),
                           ("asnum", where.asn), ("org", where.org)):
            if value:
                item.add_generated(names[side + key], value)
                item.add_generated(names[key], value).hidden = True
