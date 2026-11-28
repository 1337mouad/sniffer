# Sample captures

Public samples from https://wiki.wireshark.org/SampleCaptures, used as real-world regression tests.
They're community uploads with no stated license, so they are **not committed** (see `.gitignore`).
Tests that use them skip when a file is missing. To fetch them:

```powershell
$base = "https://wiki.wireshark.org/uploads/__moin_import__/attachments/SampleCaptures"
foreach ($f in "dhcp.pcap", "dns.cap", "ipv4frags.pcap") {
    Invoke-WebRequest "$base/$f" -OutFile "tests\captures\$f" -UseBasicParsing
}
```

| File | Size | Contents |
|---|---|---|
| `dhcp.pcap` | 1,400 B | A full DHCP exchange: Discover, Offer, Request, ACK |
| `dns.cap` | 4,338 B | Assorted DNS queries and responses (A, AAAA, MX, TXT, PTR, …) |
| `ipv4frags.pcap` | 2,990 B | Fragmented IPv4 (ICMP) |
