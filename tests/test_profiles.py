"""Configuration profiles: separate coloring rules, columns, alert rules and known domains."""

import os

import pytest

from sniffer import cli, paths
from sniffer.analysis.alerts import configured_rules, save_config
from sniffer.analysis.coloring import ColoringRule, load_rules, rules_path, save_rules
from sniffer.analysis.columns import column_choices, save_column_choices
from sniffer.features import load_features
from sniffer.features.alert_rules import learn_domains, load_known_domains

load_features()


def test_default_profile_is_the_config_folder(isolated_config):
    assert paths.list_profiles() == ["Default"]
    assert paths.active_profile() == "Default"
    assert paths.profile_dir() == isolated_config
    assert rules_path() == isolated_config / "coloring_rules.json"


def test_create_copy_switch_rename_delete(isolated_config):
    save_rules([ColoringRule("Mine", "dns", "#000000", "#ff0000")])
    learn_domains(["example.com"])
    paths.create_profile("Audit", copy_from="Default")
    paths.create_profile("Empty")
    assert paths.list_profiles() == ["Default", "Audit", "Empty"]
    paths.set_active_profile("Audit")
    assert paths.active_profile() == "Audit"
    assert rules_path() == isolated_config / "profiles" / "Audit" / "coloring_rules.json"
    assert [r.name for r in load_rules()] == ["Mine"]  # copied
    assert load_known_domains() == {"example.com"}
    paths.set_active_profile("Empty")
    assert load_rules()[0].name != "Mine"  # the built-in defaults
    assert load_known_domains() == set()
    paths.rename_profile("Empty", "Home network")
    assert paths.active_profile() == "Home network"  # followed the rename
    paths.delete_profile("Home network")
    assert paths.active_profile() == "Default"
    assert paths.list_profiles() == ["Default", "Audit"]


@pytest.mark.parametrize("name", ["Default", "", "a/b", "..", "x" * 65, "bad:name"])
def test_bad_profile_names(name):
    with pytest.raises(ValueError):
        paths.create_profile(name)


def test_profile_errors(isolated_config):
    paths.create_profile("One")
    with pytest.raises(ValueError, match="already"):
        paths.create_profile("One")
    with pytest.raises(ValueError):
        paths.delete_profile("Default")
    with pytest.raises(ValueError):
        paths.set_active_profile("Missing")
    (isolated_config / "profile.txt").write_text("Vanished")
    assert paths.active_profile() == "Default"  # a profile deleted behind our back


def test_settings_are_separate_per_profile(isolated_config):
    save_column_choices(["Process"], ["Country"])
    rules = configured_rules()
    for rule in rules:
        rule.enabled = rule.name != "New domain"
    save_config(rules)
    paths.create_profile("Quiet")
    paths.set_active_profile("Quiet")
    assert column_choices() == ([], [])
    assert all(r.enabled for r in configured_rules())
    paths.set_active_profile("Default")
    assert column_choices() == (["Process"], ["Country"])
    assert not {r.name: r for r in configured_rules()}["New domain"].enabled


def test_environment_overrides_the_saved_choice(isolated_config, monkeypatch):
    paths.create_profile("Lab")
    monkeypatch.setenv(paths.PROFILE_ENV, "Lab")
    assert paths.active_profile() == "Lab"
    assert paths.profile_dir() == isolated_config / "profiles" / "Lab"


# --- command line ---------------------------------------------------------------------------------


def run(capsys, *args):
    code = cli.main(list(args))
    out = capsys.readouterr()
    return code, out.out, out.err


def test_cli_profiles(capsys, isolated_config):
    assert run(capsys, "profiles", "new", "Audit")[0] == 0
    code, out, _ = run(capsys, "profiles", "list")
    assert out.splitlines()[0].startswith("* Default") and "  Audit" in out
    assert run(capsys, "profiles", "use", "Audit")[0] == 0
    assert paths.active_profile() == "Audit"
    code, _, err = run(capsys, "profiles", "new", "a/b")
    assert code == 2 and "can't be a profile name" in err
    assert run(capsys, "profiles", "rename", "Audit", "Work")[0] == 0
    assert run(capsys, "profiles", "delete", "Work")[0] == 0
    assert paths.list_profiles() == ["Default"]


def test_cli_profile_option(capsys, isolated_config):
    paths.create_profile("Quiet")
    paths.set_active_profile("Quiet")
    rules = configured_rules()
    for rule in rules:
        rule.enabled = False
    save_config(rules)
    paths.set_active_profile("Default")
    code, out, _ = run(capsys, "--profile", "Quiet", "alerts", "--rules")
    assert code == 0 and "[on ]" not in out and "[off] Port scan" in out
    assert os.environ[paths.PROFILE_ENV] == "Quiet"
    code, _, err = run(capsys, "--profile", "Nope", "alerts", "--rules")
    assert code == 1 and "no profile called 'Nope'" in err
