# sniffer

A customizable, Wireshark-style packet sniffer for Windows, written in Python with a PySide6 (Qt) GUI.

## Requirements

- Windows 10/11
- [Npcap](https://npcap.com). In its installer, tick **Support loopback traffic** and leave
  **Restrict Npcap driver's access to Administrators only** unticked.

## Download

1. Install Npcap (see above).
2. Download `sniffer-0.1.0-windows-x64.zip` from [Releases](https://github.com/1337mouad/sniffer/releases) and unzip it.
3. Run `SnifferApp.exe`. (`sniffer.exe` in the same folder is the command-line version.)

## Run from source

Needs 64-bit Python 3.12+.

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -e ".[gui,crypto]"
.venv\Scripts\python -m sniffer gui
```

Only capture traffic on networks you own or are allowed to monitor.
