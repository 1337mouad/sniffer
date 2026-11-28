"""Where sniffer keeps your files (coloring rules, the MAC vendor list, ...), and
configuration profiles.

A profile is a named set of the settings you shape while working: coloring rules, extra
columns, alert choices, known domains. "Default" is the config folder itself; other
profiles are folders in ``profiles/``. Downloads (vendor list, GeoIP) and plugins are
shared by all profiles.
"""

from __future__ import annotations

import os
import re
import shutil
from pathlib import Path

ENV_VAR = "SNIFFER_CONFIG_DIR"
PROFILE_ENV = "SNIFFER_PROFILE"
DEFAULT_PROFILE = "Default"
PROFILE_FILES = ("coloring_rules.json", "columns.json", "alerts.json", "known_domains.txt")
_ACTIVE_FILE = "profile.txt"
_NAME = re.compile(r"^[\w][\w .()+-]{0,63}$")


def config_dir() -> Path:
    """%APPDATA%\\sniffer on Windows, ~/.config/sniffer elsewhere ($SNIFFER_CONFIG_DIR wins)."""
    override = os.environ.get(ENV_VAR)
    if override:
        return Path(override)
    appdata = os.environ.get("APPDATA")
    return Path(appdata) / "sniffer" if appdata else Path.home() / ".config" / "sniffer"


def profiles_dir() -> Path:
    return config_dir() / "profiles"


def list_profiles() -> list[str]:
    folder = profiles_dir()
    others = sorted(p.name for p in folder.iterdir() if p.is_dir()) if folder.is_dir() else []
    return [DEFAULT_PROFILE, *(n for n in others if n != DEFAULT_PROFILE)]


def active_profile() -> str:
    """$SNIFFER_PROFILE (set by --profile), else the one last chosen, else Default."""
    name = os.environ.get(PROFILE_ENV)
    if name is None:
        try:
            name = (config_dir() / _ACTIVE_FILE).read_text(encoding="utf-8").strip()
        except OSError:
            name = DEFAULT_PROFILE
    return name if name in list_profiles() else DEFAULT_PROFILE


def profile_dir(name: str | None = None) -> Path:
    """The folder of a profile's files (the active profile by default)."""
    name = name or active_profile()
    return config_dir() if name == DEFAULT_PROFILE else profiles_dir() / name


def set_active_profile(name: str) -> None:
    if name not in list_profiles():
        raise ValueError(f"there's no profile called {name!r}")
    folder = config_dir()
    folder.mkdir(parents=True, exist_ok=True)
    (folder / _ACTIVE_FILE).write_text(name, encoding="utf-8")
    if os.environ.get(PROFILE_ENV) is not None:
        os.environ[PROFILE_ENV] = name


def check_profile_name(name: str) -> str:
    name = name.strip()
    if name == DEFAULT_PROFILE or not _NAME.match(name) or name in (".", ".."):
        raise ValueError(f"{name!r} can't be a profile name: use letters, digits, spaces, "
                         "and . ( ) + - _ (up to 64)")
    return name


def create_profile(name: str, copy_from: str | None = None) -> Path:
    """A new profile, empty (built-in defaults) or a copy of another profile's files."""
    name = check_profile_name(name)
    if name in list_profiles():
        raise ValueError(f"there's already a profile called {name!r}")
    target = profile_dir(name)
    target.mkdir(parents=True)
    if copy_from is not None:
        source = profile_dir(copy_from)
        for file in PROFILE_FILES:
            if (source / file).is_file():
                shutil.copy2(source / file, target / file)
    return target


def rename_profile(old: str, new: str) -> None:
    if old == DEFAULT_PROFILE or old not in list_profiles():
        raise ValueError(f"can't rename {old!r}")
    new = check_profile_name(new)
    if new in list_profiles():
        raise ValueError(f"there's already a profile called {new!r}")
    was_active = active_profile() == old
    profile_dir(old).rename(profile_dir(new))
    if was_active:
        set_active_profile(new)


def delete_profile(name: str) -> None:
    if name == DEFAULT_PROFILE or name not in list_profiles():
        raise ValueError(f"can't delete {name!r}")
    if active_profile() == name:
        set_active_profile(DEFAULT_PROFILE)
    shutil.rmtree(profile_dir(name))
