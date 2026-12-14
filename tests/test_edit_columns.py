"""Edit columns on the device list (1.133, owner 12 Dec): each person chooses, adds and orders the list's columns,
for every tab or one tab, kept by Rollcall (uiprefs.py) like the new or classic look."""
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
import uiprefs  # noqa: E402

PAGE = (ROOT / "rollcall" / "app" / "web" / "index.html").read_text(encoding="utf-8")


def test_the_page_and_rollcall_agree_on_the_columns():
    base = re.findall(r'\{key: "(\w+)",\s+label:', PAGE.split("const COLUMNS = [", 1)[1].split("];", 1)[0])
    extra = re.findall(r'\{key: "(\w+)", label:', PAGE.split("const EXTRA_COLUMNS = [", 1)[1].split("];", 1)[0])
    assert base[:2] == ["status", "name"]
    assert sorted(base[2:] + extra) == sorted(uiprefs.COLUMN_KEYS)
    assert 'id="editCols"' in PAGE and 'id="colDlg"' in PAGE


def test_choices_are_kept_per_person_and_per_tab(tmp_path):
    p = uiprefs.UiPrefs(tmp_path / "ui.json")
    p.set("u1", {"columns": ["ip", "agent_version", "os"]})
    p.set("u1", {"tab_columns": {"srv": ["agent_version", "disk", "updates", "restart"]}})
    p.set("u1", {"tab_columns": {"net": ["ip", "latency"]}})
    got = p.get("u1", "classic")
    assert got["columns"] == ["ip", "agent_version", "os"]
    assert got["tab_columns"] == {"srv": ["agent_version", "disk", "updates", "restart"], "net": ["ip", "latency"]}
    p.set("u1", {"tab_columns": {"srv": None}})                   # back to the person's usual columns there
    assert uiprefs.UiPrefs(tmp_path / "ui.json").get("u1", "classic")["tab_columns"] == {"net": ["ip", "latency"]}
    assert p.get("u2", "classic")["columns"] is None              # someone else: the standard ones


@pytest.mark.parametrize("bad", [{"columns": ["ip", "ip"]}, {"columns": ["status"]}, {"columns": ["nope"]}, {"columns": "ip"},
                                 {"tab_columns": {"../x": ["ip"]}}, {"tab_columns": {"srv": ["nope"]}}, {"tab_columns": []}])
def test_nonsense_is_refused(tmp_path, bad):
    with pytest.raises(ValueError):
        uiprefs.UiPrefs(tmp_path / "ui.json").set("u1", bad)


def test_a_wide_list_scrolls_in_its_own_box():
    """Owner, 13 Dec: with many columns the end was cut off and the sideways scroll bar sat below the last device."""
    fit = PAGE.split("function fitTable() {", 1)[1].split("\nfunction ", 1)[0]
    assert 'classList.add("wide")' in fit and "maxHeight" in fit and "--c1w" in fit
    assert ".wrap.wide{overflow:auto" in PAGE and ".wrap.wide thead th{position:sticky;top:0" in PAGE


def test_this_tab_is_the_default_and_every_tab_comes_last():
    """Owner, 13 Dec: changing columns applies to the tab in view unless every tab is chosen, listed last."""
    dlg = PAGE.split('<dialog id="colDlg">', 1)[1].split("</dialog>", 1)[0]
    assert dlg.index('value="tab" checked') < dlg.index('value="all"')
    assert 'value="all" checked' not in dlg
    opener = PAGE.split('if (e.target.closest("#editCols")) {', 1)[1].split("return;", 1)[0]
    assert "input[name=\"colFor\"][value=\"tab\"]').checked = true" in opener
