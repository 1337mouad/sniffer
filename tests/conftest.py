"""Shared test setup: keep tests away from your real config folder."""

import os

import pytest

from sniffer import geo, paths, plugins, resolve
from sniffer.paths import ENV_VAR


@pytest.fixture(autouse=True)
def isolated_config(tmp_path_factory, monkeypatch):
    """Coloring rules, the MAC vendor list, ... are read from (and written to) a temp folder,
    and no plugins are loaded unless a test asks for them."""
    folder = tmp_path_factory.mktemp("config")
    monkeypatch.setenv(ENV_VAR, str(folder))
    monkeypatch.setenv(plugins.ENV_VAR, "")
    resolve.vendors.cache_clear()
    geo._databases = None  # GeoIP databases are looked for in the temp folder
    profile = os.environ.pop(paths.PROFILE_ENV, None)  # --profile sets it for the process
    yield folder
    resolve.vendors.cache_clear()
    geo._databases = None
    os.environ.pop(paths.PROFILE_ENV, None)
    if profile is not None:
        os.environ[paths.PROFILE_ENV] = profile
