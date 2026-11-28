import sys

import pytest

from sniffer.capture import npcap


def test_missing_library_raises_with_install_hint(tmp_path):
    missing = str(tmp_path / "wpcap.dll")
    with pytest.raises(npcap.NpcapNotFoundError) as info:
        npcap.open_library([missing])
    message = str(info.value)
    assert "No packet capture library found" in message
    assert missing in message
    assert npcap.LIB_ENV_VAR in message


def test_env_var_override_is_tried_first(monkeypatch):
    monkeypatch.setenv(npcap.LIB_ENV_VAR, r"D:\custom\wpcap.dll")
    assert next(npcap.candidate_paths()) == r"D:\custom\wpcap.dll"


@pytest.mark.skipif(sys.platform != "win32", reason="Windows search path")
def test_windows_only_loads_npcap_not_legacy_winpcap(monkeypatch):
    monkeypatch.delenv(npcap.LIB_ENV_VAR, raising=False)
    assert list(npcap.candidate_paths()) == [str(npcap.NPCAP_DIR / "wpcap.dll")]


def test_is_available_false_when_library_missing(monkeypatch):
    def missing():
        raise npcap.NpcapNotFoundError("nope")

    monkeypatch.setattr(npcap, "load", missing)
    assert npcap.is_available() is False


@pytest.mark.npcap
@pytest.mark.skipif(not npcap.is_available(), reason="Npcap/libpcap not installed")
def test_real_library_reports_version():
    assert "libpcap" in npcap.load().version().lower()
