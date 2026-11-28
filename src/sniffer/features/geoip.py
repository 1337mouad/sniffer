"""GeoIP columns: the country and network (AS) of a packet's internet side.

The lookups and fields are in ``sniffer.geo``; these columns read the fields. When both
addresses are on the internet they show "source → destination".
"""

from __future__ import annotations

from sniffer.api import add_column


def _pair(d, key: str) -> str:
    for prefix in ("ip", "ipv6"):
        source = d.value(f"{prefix}.geoip.src_{key}")
        destination = d.value(f"{prefix}.geoip.dst_{key}")
        if source and destination:
            return f"{source} → {destination}"
        if source or destination:
            return str(source or destination)
    return ""


def country_column(d) -> str:
    return _pair(d, "country_iso")


def as_column(d) -> str:
    for prefix in ("ip", "ipv6"):
        for side in ("dst", "src"):
            org = d.value(f"{prefix}.geoip.{side}_org")
            if org:
                return f"AS{d.value(f'{prefix}.geoip.{side}_asnum')} {org}"
    return ""


add_column("Country", func=country_column, width=90, visible=False,
           description="Country of the internet address(es) (needs a GeoIP database)")
add_column("AS", func=as_column, width=200, visible=False,
           description="Network (autonomous system) of the internet side (needs an ASN "
           "database)")
