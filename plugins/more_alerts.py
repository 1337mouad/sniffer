"""Example alert rules: a big upload to the internet, and plain DNS to an outside resolver.

One rule is Python (it keeps a running total per conversation, with a threshold you can
change in Tools > Alert Rules); the other is just a display filter.
"""

from sniffer.api import add_alert
from sniffer.features.common import addresses, conversation, is_local


def big_upload(d, state):
    source, destination = addresses(d)
    if source is None or not is_local(source) or is_local(destination):
        return None
    key = conversation(d)
    if key is None:
        return None
    sent = state.setdefault("sent", {})
    sent[key] = sent.get(key, 0) + d.frame.original_length
    limit = state["settings"]["megabytes"] * 1_000_000
    if sent[key] >= limit:
        return (f"{source} sent over {state['settings']['megabytes']:g} MB to {destination} "
                "in one connection", key)
    return None


add_alert("Big upload", func=big_upload, severity="warning", cooldown=3600,
          settings={"megabytes": 50},
          description="One connection sending a lot of data from here to the internet")

add_alert("Plain DNS to the internet",
          filter="dns && udp.dstport == 53 && !(ip.dst == 10.0.0.0/8 || ip.dst == 172.16.0.0/12"
                 " || ip.dst == 192.168.0.0/16)",
          message=lambda d: f"Unencrypted DNS to {d.value('ip.dst')}: that resolver (and "
                            "anyone on the way) sees every name you look up",
          key=lambda d: str(d.value("ip.dst")), severity="info", cooldown=86400,
          description="DNS queries sent unencrypted to a resolver outside your network")
