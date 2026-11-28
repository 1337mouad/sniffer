"""DHCP (RFC 2131/2132) and plain BOOTP."""

from __future__ import annotations

from sniffer.core.fields import Base, FieldType, field, protocol
from sniffer.core.registry import REGISTRY
from sniffer.core.tree import Severity
from sniffer.dissectors.constants import duration
from sniffer.resolve import learn_name

MAGIC_COOKIE = 0x63825363
MESSAGE_TYPES = {
    1: "Discover", 2: "Offer", 3: "Request", 4: "Decline", 5: "ACK", 6: "NAK", 7: "Release",
    8: "Inform", 9: "Force Renew", 10: "Lease query", 11: "Lease Unassigned",
    12: "Lease Unknown", 13: "Lease Active",
}
OPTION_NAMES = {
    0: "Padding", 1: "Subnet Mask", 2: "Time Offset", 3: "Router", 4: "Time Server",
    6: "Domain Name Server", 12: "Host Name", 15: "Domain Name", 17: "Root Path",
    26: "Interface MTU", 28: "Broadcast Address", 31: "Perform Router Discover",
    33: "Static Route", 42: "Network Time Protocol Servers", 43: "Vendor-Specific Information",
    44: "NetBIOS over TCP/IP Name Server", 46: "NetBIOS over TCP/IP Node Type",
    47: "NetBIOS over TCP/IP Scope", 50: "Requested IP Address", 51: "IP Address Lease Time",
    52: "Option Overload", 53: "DHCP Message Type", 54: "DHCP Server Identifier",
    55: "Parameter Request List", 56: "Message", 57: "Maximum DHCP Message Size",
    58: "Renewal Time Value", 59: "Rebinding Time Value", 60: "Vendor class identifier",
    61: "Client identifier", 66: "TFTP Server Name", 67: "Bootfile name",
    77: "User Class Information", 81: "Client Fully Qualified Domain Name",
    82: "Agent Information Option", 108: "IPv6-Only Preferred", 114: "DHCP Captive-Portal",
    116: "DHCP Auto-Configuration", 119: "Domain Search", 121: "Classless Static Route",
    145: "Forcerenew Nonce Capable", 249: "Private/Classless Static Route (Microsoft)",
    252: "Private/Proxy autodiscovery", 255: "End",
}

PROTO = protocol("dhcp", "Dynamic Host Configuration Protocol", "DHCP")
OP = field("dhcp.type", "Message type", strings={1: "Boot Request", 2: "Boot Reply"})
HW_TYPE = field("dhcp.hw.type", "Hardware type", base=Base.HEX, strings={1: "Ethernet"})
HW_LEN = field("dhcp.hw.len", "Hardware address length")
HOPS = field("dhcp.hops", "Hops")
XID = field("dhcp.id", "Transaction ID", base=Base.HEX)
SECS = field("dhcp.secs", "Seconds elapsed")
FLAGS = field("dhcp.flags", "Bootp flags", base=Base.HEX)
FLAG_BROADCAST = field("dhcp.flags.bc", "Broadcast flag", FieldType.BOOL, bitmask=0x8000,
                       strings={0: "Unicast", 1: "Broadcast"})
FLAG_RESERVED = field("dhcp.flags.reserved", "Reserved flags", base=Base.HEX, bitmask=0x7FFF)
CLIENT_IP = field("dhcp.ip.client", "Client IP address", FieldType.IPV4)
YOUR_IP = field("dhcp.ip.your", "Your (client) IP address", FieldType.IPV4)
SERVER_IP = field("dhcp.ip.server", "Next server IP address", FieldType.IPV4)
RELAY_IP = field("dhcp.ip.relay", "Relay agent IP address", FieldType.IPV4)
CLIENT_MAC = field("dhcp.hw.mac_addr", "Client MAC address", FieldType.MAC)
HW_PADDING = field("dhcp.hw.addr_padding", "Client hardware address padding", FieldType.BYTES)
HW_ADDR = field("dhcp.hw.addr", "Client hardware address", FieldType.BYTES)
SERVER_NAME = field("dhcp.server", "Server host name", FieldType.STRING)
BOOT_FILE = field("dhcp.file", "Boot file name", FieldType.STRING)
COOKIE = field("dhcp.cookie", "Magic cookie", base=Base.HEX)

OPTION = field("dhcp.option.type", "Option", strings=OPTION_NAMES)
OPTION_LEN = field("dhcp.option.length", "Length")
OPTION_VALUE = field("dhcp.option.value", "Value", FieldType.BYTES)
OPTION_END = field("dhcp.option.end", "Option End")
PADDING = field("dhcp.option.padding", "Padding", FieldType.BYTES)
MESSAGE_TYPE = field("dhcp.option.dhcp", "DHCP", strings=MESSAGE_TYPES)
REQUEST_ITEM = field("dhcp.option.request_list_item", "Parameter Request List Item",
                     strings=OPTION_NAMES)
CLIENT_ID_TYPE = field("dhcp.option.client_id.type", "Hardware type", base=Base.HEX,
                       strings={0: "Non-hardware", 1: "Ethernet"})
CLIENT_ID_MAC = field("dhcp.option.client_id.mac", "Client MAC address", FieldType.MAC)
CLIENT_ID = field("dhcp.option.client_id", "Client Identifier", FieldType.BYTES)
FQDN_FLAGS = field("dhcp.fqdn.flags", "Flags", base=Base.HEX)
FQDN_NAME = field("dhcp.fqdn.name", "Client name", FieldType.STRING)

# code -> (field, kind); kinds: ip, ips, str, time (u32 seconds), u8, u16, u32
_SIMPLE = {
    1: (field("dhcp.option.subnet_mask", "Subnet Mask", FieldType.IPV4), "ip"),
    3: (field("dhcp.option.router", "Router", FieldType.IPV4), "ips"),
    4: (field("dhcp.option.time_server", "Time Server", FieldType.IPV4), "ips"),
    6: (field("dhcp.option.domain_name_server", "Domain Name Server", FieldType.IPV4), "ips"),
    12: (field("dhcp.option.hostname", "Host Name", FieldType.STRING), "str"),
    15: (field("dhcp.option.domain_name", "Domain Name", FieldType.STRING), "str"),
    26: (field("dhcp.option.interface_mtu", "Interface MTU"), "u16"),
    28: (field("dhcp.option.broadcast_address", "Broadcast Address", FieldType.IPV4), "ip"),
    42: (field("dhcp.option.ntp_server", "Network Time Protocol Server", FieldType.IPV4), "ips"),
    44: (field("dhcp.option.netbios_over_tcpip_name_server",
               "NetBIOS over TCP/IP Name Server", FieldType.IPV4), "ips"),
    46: (field("dhcp.option.netbios_over_tcpip_node_type", "NetBIOS over TCP/IP Node Type",
               strings={1: "B-node", 2: "P-node", 4: "M-node", 8: "H-node"}), "u8"),
    50: (field("dhcp.option.requested_ip_address", "Requested IP Address", FieldType.IPV4),
         "ip"),
    51: (field("dhcp.option.ip_address_lease_time", "IP Address Lease Time"), "time"),
    54: (field("dhcp.option.dhcp_server_id", "DHCP Server Identifier", FieldType.IPV4), "ip"),
    56: (field("dhcp.option.message", "Message", FieldType.STRING), "str"),
    57: (field("dhcp.option.dhcp_max_message_size", "Maximum DHCP Message Size"), "u16"),
    58: (field("dhcp.option.renewal_time_value", "Renewal Time Value"), "time"),
    59: (field("dhcp.option.rebinding_time_value", "Rebinding Time Value"), "time"),
    60: (field("dhcp.option.vendor_class_id", "Vendor class identifier", FieldType.STRING),
         "str"),
    66: (field("dhcp.option.tftp_server_name", "TFTP Server Name", FieldType.STRING), "str"),
    67: (field("dhcp.option.bootfile_name", "Bootfile name", FieldType.STRING), "str"),
    108: (field("dhcp.option.ipv6_only_preferred", "IPv6-Only Preferred"), "time"),
    114: (field("dhcp.option.captive_portal", "Captive Portal", FieldType.STRING), "str"),
    252: (field("dhcp.option.proxy_autodiscovery", "Proxy autodiscovery", FieldType.STRING),
          "str"),
}
_SIZES = {"ip": 4, "u8": 1, "u16": 2, "u32": 4, "time": 4}


@REGISTRY.dissector(PROTO)
def dissect_dhcp(buf, pkt, tree):
    op, hw_type, hw_len = buf.u8(0), buf.u8(1), buf.u8(2)
    xid = buf.u32(4)
    pkt.columns.set(protocol="DHCP", info=f"DHCP - Transaction ID 0x{xid:08x}")
    node = tree.add_protocol(PROTO, buf)
    node.add(OP, 0, 1)
    node.add(HW_TYPE, 1, 1)
    node.add(HW_LEN, 2, 1)
    node.add(HOPS, 3, 1)
    node.add(XID, 4, 4)
    node.add(SECS, 8, 2)
    flags = node.add(FLAGS, 10, 2)
    broadcast = flags.add(FLAG_BROADCAST, 10, 2).value
    flags.add(FLAG_RESERVED, 10, 2)
    flags.label = f"Bootp flags: 0x{flags.value:04x} ({'Broadcast' if broadcast else 'Unicast'})"
    for f, offset in ((CLIENT_IP, 12), (YOUR_IP, 16), (SERVER_IP, 20), (RELAY_IP, 24)):
        node.add(f, offset, 4)
    if hw_type == 1 and hw_len == 6:
        node.add(CLIENT_MAC, 28, 6)
        node.add(HW_PADDING, 34, 10)
    else:
        node.add(HW_ADDR, 28, 16)
    for f, offset, size in ((SERVER_NAME, 44, 64), (BOOT_FILE, 108, 128)):
        item = node.add(f, offset, size)
        if not item.value:
            item.label = f"{f.name} not given"

    if buf.reported_length < 240 or buf.u32(236) != MAGIC_COOKIE:
        kind = {1: "Boot Request", 2: "Boot Reply"}.get(op, "Unknown op")
        node.label = f"Bootstrap Protocol ({kind})"
        pkt.columns.set(protocol="BOOTP", info=f"{kind} - Transaction ID 0x{xid:08x}")
        return None

    node.add(COOKIE, 236, 4, label="Magic cookie: DHCP")
    message_type = _options(buf, node, 240)
    if message_type is not None:
        name = MESSAGE_TYPES.get(message_type, f"Unknown message type ({message_type})")
        node.label = f"Dynamic Host Configuration Protocol ({name})"
        pkt.columns.set(info=f"DHCP {name} - Transaction ID 0x{xid:08x}")
    # Passive name resolution: a client asking for an address tells us its host name.
    hostname = node.find("dhcp.option.hostname")
    address = node.find("dhcp.option.requested_ip_address") or node.find("dhcp.ip.client")
    if hostname is not None and address is not None and int(address.value):
        learn_name(pkt.state.setdefault("names", {}), address.value, hostname.value)
    return None


def _options(buf, node, offset) -> int | None:
    """Show every option; return the DHCP message type (option 53) if present."""
    message_type = None
    end = buf.reported_length
    while offset < end:
        code = buf.u8(offset)
        if code == 0:  # padding: show a run of zeros as one item
            run = offset
            while run < buf.captured_length and buf.u8(run) == 0:
                run += 1
            node.add(PADDING, offset, run - offset)
            offset = run
            continue
        if code == 255:
            end_option = node.add(OPTION, offset, 1, value=code, label="Option: (255) End")
            end_option.add(OPTION_END, offset, 1)
            offset += 1
            if offset < buf.captured_length:
                node.add(PADDING, offset, buf.captured_length - offset)
            break
        length = buf.u8(offset + 1)
        name = OPTION_NAMES.get(code, "Unknown")
        option = node.add(OPTION, offset, 2 + length, value=code,
                          label=f"Option: ({code}) {name}")
        option.add(OPTION_LEN, offset + 1, 1)
        buf.get_bytes(offset + 2, length)  # the whole value must be there
        suffix = _option_value(buf, option, code, name, offset + 2, length)
        if code == 53 and length:
            message_type = buf.u8(offset + 2)
        if suffix:
            option.label += f" ({suffix})"
        offset += 2 + length
    return message_type


def _option_value(buf, option, code, name, start, length) -> str | None:
    if code == 53 and length == 1:
        value = option.add(MESSAGE_TYPE, start, 1).value
        return MESSAGE_TYPES.get(value, str(value))
    if code == 55:
        for i in range(length):
            option.add(REQUEST_ITEM, start + i, 1)
        return None
    if code == 61 and length >= 1:
        id_type = option.add(CLIENT_ID_TYPE, start, 1).value
        if id_type == 1 and length == 7:
            option.add(CLIENT_ID_MAC, start + 1, 6)
        elif length > 1:
            option.add(CLIENT_ID, start + 1, length - 1)
        return None
    if code == 81 and length >= 3:
        option.add(FQDN_FLAGS, start, 1)
        if length > 3:
            option.add(FQDN_NAME, start + 3, length - 3)
        return None
    if code in _SIMPLE:
        f, kind = _SIMPLE[code]
        if kind == "str":
            if length:
                option.add(f, start, length)
            return None
        if kind == "ips":
            if length % 4:
                problem = f"{name}: length {length} is not a multiple of 4"
                option.add_expert(Severity.WARNING, problem, start - 1, 1)
            for i in range(0, length - length % 4, 4):
                option.add(f, start + i, 4)
            return None
        size = _SIZES[kind]
        if length != size:
            option.add_expert(Severity.WARNING, f"{name}: expected {size} bytes, got {length}",
                              start - 1, 1)
            if length:
                option.add(OPTION_VALUE, start, length)
            return None
        if kind == "time":
            seconds = buf.u32(start)
            option.add(f, start, 4, label=f"{f.name}: {seconds} ({duration(seconds)})")
            return None
        option.add(f, start, size)
        return None
    if length:
        option.add(OPTION_VALUE, start, length)
    return None


REGISTRY.register("udp.port", 67, "dhcp")
REGISTRY.register("udp.port", 68, "dhcp")
