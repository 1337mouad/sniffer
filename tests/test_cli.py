from ipaddress import IPv4Address
from types import SimpleNamespace

import pytest

from sniffer import cli, printing
from sniffer.capture import interfaces, npcap
from sniffer.capture.interfaces import Address, Interface
from sniffer.core import linktypes
from sniffer.fileio import PcapngWriter, open_capture
from sniffer.fileio.pcap import PcapReader, PcapWriter

from loopback import UdpTraffic, loopback_interface
from packets import TS, ethernet, frame, ipv4, udp

FAKE_LIB = SimpleNamespace(version=lambda: "Npcap version 1.88, based on libpcap version 1.10.6")

WIFI = Interface(
    index=1,
    name=r"\Device\NPF_{11111111-2222-3333-4444-555555555555}",
    description="Intel(R) Wi-Fi 6 AX201",
    flags=npcap.PCAP_IF_UP | npcap.PCAP_IF_WIRELESS | npcap.PCAP_IF_CONNECTION_STATUS_CONNECTED,
    addresses=(
        Address(IPv4Address("192.168.1.23"), IPv4Address("255.255.255.0"),
                IPv4Address("192.168.1.255")),
    ),
    friendly_name="Wi-Fi",
)
LOOPBACK = Interface(
    index=2,
    name=r"\Device\NPF_Loopback",
    description="Adapter for loopback traffic capture",
    flags=npcap.PCAP_IF_UP | npcap.PCAP_IF_LOOPBACK,
    friendly_name="Loopback",
)


@pytest.fixture
def fake_npcap(monkeypatch):
    def use(found):
        monkeypatch.setattr(npcap, "load", lambda: FAKE_LIB)
        monkeypatch.setattr(interfaces, "list_interfaces", lambda lib=None: found)

    return use


def test_no_command_prints_help(capsys):
    assert cli.main([]) == 0
    assert "interfaces" in capsys.readouterr().out


def test_interfaces_table(fake_npcap, capsys):
    fake_npcap([WIFI, LOOPBACK])
    assert cli.main(["interfaces"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines[0].startswith("Npcap version 1.88")
    assert lines[2].split() == ["#", "Name", "Status", "IPv4"]
    assert "Wi-Fi" in lines[3] and "up, connected, wireless" in lines[3]
    assert lines[3].endswith("192.168.1.23/24")
    assert "Loopback" in lines[4] and lines[4].endswith("-")


def test_interfaces_verbose_shows_device_and_broadcast(fake_npcap, capsys):
    fake_npcap([WIFI])
    assert cli.main(["interfaces", "-v"]) == 0
    out = capsys.readouterr().out
    assert "1. Wi-Fi" in out
    assert WIFI.name in out
    assert "Intel(R) Wi-Fi 6 AX201" in out
    assert "192.168.1.23/24 (broadcast 192.168.1.255)" in out


def test_interfaces_none_found_explains_admin_restriction(fake_npcap, capsys):
    fake_npcap([])
    assert cli.main(["interfaces"]) == 1
    assert "Administrators only" in capsys.readouterr().err


def test_capture_unknown_interface(fake_npcap, capsys):
    fake_npcap([WIFI, LOOPBACK])
    assert cli.main(["capture", "-i", "bluetooth"]) == 1
    assert "no interface matches 'bluetooth'" in capsys.readouterr().err


def test_capture_rejects_bad_count(capsys):
    with pytest.raises(SystemExit):
        cli.main(["capture", "-c", "0"])
    assert "must be a positive" in capsys.readouterr().err


def test_read_prints_one_line_per_packet(tmp_path, capsys):
    path = tmp_path / "two.pcap"
    with PcapWriter(path, linktypes.ETHERNET) as writer:
        writer.write(frame(ethernet(ipv4(udp(53000, 53, b"q"), 17), 0x0800), number=1))
        writer.write(frame(ethernet(ipv4(udp(53, 53000, b"a"), 17), 0x0800), number=2,
                           timestamp_ns=TS + 20_000_000))
    assert cli.main(["read", str(path)]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines[0] == printing.HEADER
    assert len(lines) == 3
    # 43 bytes = Ethernet 14 + IPv4 20 + UDP 8 + 1 byte of payload
    assert lines[1].split()[:6] == ["1", "0.000000", "192.168.1.2", "93.184.216.34", "DNS", "43"]
    assert lines[2].split()[1] == "0.020000"


def test_read_count_limits_output(tmp_path, capsys):
    path = tmp_path / "many.pcap"
    with PcapWriter(path, linktypes.RAW) as writer:
        for n in range(1, 6):
            writer.write(frame(ipv4(udp(1, 2), 17), link_type=linktypes.RAW, number=n))
    assert cli.main(["read", str(path), "-c", "2"]) == 0
    assert len(capsys.readouterr().out.splitlines()) == 3  # header + 2


def test_read_missing_or_wrong_file(tmp_path, capsys):
    assert cli.main(["read", str(tmp_path / "missing.pcap")]) == 1
    assert "cannot read" in capsys.readouterr().err
    notes = tmp_path / "notes.txt"
    notes.write_text("hello, this is not a capture")
    assert cli.main(["read", str(notes)]) == 1
    assert "not a pcap or pcapng file" in capsys.readouterr().err


@pytest.mark.npcap
@pytest.mark.skipif(not npcap.is_available(), reason="Npcap/libpcap not installed")
def test_capture_to_file_then_read_it_back(tmp_path, capsys):
    path = tmp_path / "loop.pcap"
    loop = loopback_interface()
    with UdpTraffic() as traffic:
        code = cli.main([
            "capture", "-i", str(loop.index), "-f", f"udp port {traffic.port}",
            "-c", "3", "-d", "10", "-w", str(path),
        ])
    out, err = capsys.readouterr()
    assert code == 0, err
    assert f"Capturing on '{loop.display_name}'" in err
    assert "3 packets captured" in err and f"saved to {path}" in err
    assert len(out.splitlines()) == 4  # header + 3 packets

    with PcapReader(path) as reader:
        saved = list(reader)
    assert reader.link_type == linktypes.NULL
    assert len(saved) == 3 and all(UdpTraffic.PAYLOAD in f.data for f in saved)

    assert cli.main(["read", str(path)]) == 0
    assert len(capsys.readouterr().out.splitlines()) == 4


@pytest.mark.npcap
@pytest.mark.skipif(not npcap.is_available(), reason="Npcap/libpcap not installed")
def test_capture_to_pcapng_keeps_interface_details(tmp_path, capsys):
    path = tmp_path / "loop.pcapng"
    loop = loopback_interface()
    with UdpTraffic() as traffic:
        bpf = f"udp port {traffic.port}"
        code = cli.main(["capture", "-i", str(loop.index), "-f", bpf, "-c", "2", "-d", "10",
                         "-q", "-w", str(path)])
    assert code == 0, capsys.readouterr().err
    assert "(pcapng)" in capsys.readouterr().err
    with open_capture(path) as reader:
        assert len(list(reader)) == 2
        (info,) = reader.interfaces
        assert (info.name, info.description, info.filter) == (loop.name, loop.display_name, bpf)
        assert reader.sections[0].os.startswith("Windows")


def test_read_and_info_on_pcapng(tmp_path, capsys):
    path = tmp_path / "two.pcapng"
    with PcapngWriter(path) as writer:
        writer.write(frame(ethernet(ipv4(udp(53000, 53, b"q"), 17), 0x0800), number=1))
        writer.write(frame(ethernet(ipv4(udp(53, 53000, b"a"), 17), 0x0800), number=2,
                           timestamp_ns=TS + 2_000_000_000))
    assert cli.main(["read", str(path)]) == 0
    assert len(capsys.readouterr().out.splitlines()) == 3

    assert cli.main(["info", str(path)]) == 0
    info = dict(line.split(":", 1) for line in capsys.readouterr().out.splitlines()
                if ":" in line and not line.startswith(" "))
    assert info["Format"].strip() == "pcapng"
    assert info["Packets"].strip() == "2"
    assert info["Duration"].strip() == "2.000000 seconds"
    assert info["Interfaces"].strip() == "#0 [Ethernet]"
    assert info["Written by"].strip().startswith("sniffer ")


def write_dns_capture(path, count=6):
    with PcapngWriter(path) as writer:
        for i in range(count):
            ports = (53000 + i, 53) if i % 2 == 0 else (53, 53000 + i)
            writer.write(frame(ethernet(ipv4(udp(*ports, b"x"), 17), 0x0800), number=i + 1,
                               timestamp_ns=TS + i * 1_000_000))


def test_read_with_a_display_filter_keeps_frame_numbers(tmp_path, capsys):
    write_dns_capture(tmp_path / "dns.pcapng")
    assert cli.main(["read", str(tmp_path / "dns.pcapng"), "-Y", "udp.srcport == 53"]) == 0
    rows = capsys.readouterr().out.splitlines()[1:]
    assert [row.split()[0] for row in rows] == ["2", "4", "6"]
    assert rows[0].split()[1] == "0.001000"  # time still counts from the first packet


def test_read_count_applies_after_the_filter(tmp_path, capsys):
    write_dns_capture(tmp_path / "dns.pcapng")
    assert cli.main(["read", str(tmp_path / "dns.pcapng"), "-Y", "udp.srcport == 53",
                     "-c", "2"]) == 0
    assert [r.split()[0] for r in capsys.readouterr().out.splitlines()[1:]] == ["2", "4"]


def test_bad_display_filter_is_explained(tmp_path, capsys):
    write_dns_capture(tmp_path / "dns.pcapng")
    assert cli.main(["read", str(tmp_path / "dns.pcapng"), "-Y", "udp.prot == 53"]) == 1
    err = capsys.readouterr().err.splitlines()
    assert err[0] == ('error: invalid display filter: unknown field "udp.prot" '
                      '(did you mean "udp.port"?)')
    assert err[1:] == ["    udp.prot == 53", "    ^~~~~~~~"]


def test_fields_command(capsys):
    assert cli.main(["fields", "dns.qry"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert any(line.split()[:2] == ["dns.qry.name", "string"] for line in lines)
    assert cli.main(["fields", "no-such-thing"]) == 1


@pytest.mark.npcap
@pytest.mark.skipif(not npcap.is_available(), reason="Npcap/libpcap not installed")
def test_capture_with_a_display_filter(capsys):
    loop = loopback_interface()
    with UdpTraffic() as traffic:
        code = cli.main(["capture", "-i", str(loop.index), "-f", "udp", "-d", "10", "-c", "2",
                         "-Y", f"udp.dstport == {traffic.port} && udp.length > 8"])
    out, err = capsys.readouterr()
    assert code == 0, err
    assert len(out.splitlines()) == 3  # header + the 2 matching packets
    assert "2 matched the display filter" in err


def tcp_scenario_file(tmp_path):
    from tcp_scenario import frames

    path = tmp_path / "tcp.pcapng"
    with PcapngWriter(path) as writer:
        for f in frames():
            writer.write(f)
    return str(path)


def test_follow_command(tmp_path, capsys):
    from tcp_scenario import REQUEST, A, B, C, D

    path = tcp_scenario_file(tmp_path)
    assert cli.main(["follow", path, "--tcp", "0"]) == 0
    out, err = capsys.readouterr()
    assert out == (REQUEST + A + B + C + D).decode() + "\n"
    assert "A 10.0.0.1:50000 sent 18 bytes, B 10.0.0.2:80 sent 350 bytes" in err
    assert cli.main(["follow", path, "--frame", "11", "--side", "a"]) == 0
    assert capsys.readouterr().out == REQUEST.decode() + "\n"
    assert cli.main(["follow", path, "--udp", "0"]) == 1
    assert "no UDP stream 0" in capsys.readouterr().err


def test_follow_command_raw_bytes(tmp_path, capsysbinary):
    from tcp_scenario import A, B, C, D

    path = tcp_scenario_file(tmp_path)
    assert cli.main(["follow", path, "--tcp", "0", "--side", "b", "--format", "raw"]) == 0
    assert capsysbinary.readouterr().out == A + B + C + D


def test_stats_command(tmp_path, capsys):
    path = tcp_scenario_file(tmp_path)
    assert cli.main(["stats", path]) == 0
    out = capsys.readouterr().out
    assert "Protocol Hierarchy" in out and "IPv4 Conversations (1)" in out
    assert "Note" in out and "fast retransmission" in out
    assert cli.main(["stats", path, "--endpoints", "tcp", "--io", "0.01"]) == 0
    out = capsys.readouterr().out
    assert "TCP Endpoints (2)" in out and "10.0.0.2:80" in out and "I/O per 0.01 s" in out
    assert cli.main(["stats", path, "--conversations", "tcp", "-Y", "tcp.len > 0"]) == 0
    assert "TCP Conversations (1)" in capsys.readouterr().out


def test_oui_lookup(capsys):
    assert cli.main(["oui", "lookup", "08:00:27:aa:bb:cc"]) == 0
    assert capsys.readouterr().out.strip() == "VirtualBox_aa:bb:cc  (VirtualBox)"
    assert cli.main(["oui", "lookup", "not-a-mac"]) == 1


def test_read_with_name_resolution(tmp_path, capsys):
    from test_filter import build_packets

    path = tmp_path / "mix.pcapng"
    with PcapngWriter(path) as writer:
        for i, (_, data, link_type) in enumerate(build_packets()):
            writer.write(frame(data, number=i + 1, link_type=link_type))
    assert cli.main(["read", str(path), "-N", "-Y", "tcp"]) == 0
    rows = capsys.readouterr().out.splitlines()[1:]
    assert rows[0].split()[3] == "cdn.example.com"  # learned from the DNS answer before it


def test_info_on_a_missing_file(tmp_path, capsys):
    assert cli.main(["info", str(tmp_path / "nope.pcapng")]) == 1
    assert "cannot read" in capsys.readouterr().err


def test_interfaces_without_npcap_explains_how_to_install(monkeypatch, capsys):
    def missing():
        raise npcap.NpcapNotFoundError(npcap._not_found_message([]))

    monkeypatch.setattr(npcap, "load", missing)
    assert cli.main(["interfaces"]) == 1
    err = capsys.readouterr().err
    assert err.startswith("error: No packet capture library found")
