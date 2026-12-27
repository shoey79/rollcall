#!/usr/bin/env python3
"""Write the guide's Options table (DOCS.md, Reference) from the settings themselves (owner, 27 Dec: "check all docs
match what Rollcall does today"): the same groups, names and descriptions as the dashboard's Settings, and the defaults
from config.yaml, so it can't fall behind again.

    python tools/docs_options.py          # rewrite the table in rollcall/DOCS.md
    python tools/docs_options.py --check  # exit 1 if it's out of date (the tests run this)
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
import settingslib as S  # noqa: E402

DOCS = ROOT / "rollcall" / "DOCS.md"
HEAD = "| Option | Default | What it does |\n|---|---|---|\n"
SECRET = re.compile(r"(password|secret|api_key|_key$|token)")
EXTRA = {"hosts": ("`[]`", "Optional bulk import of devices; see [Adding and editing devices](#adding-and-editing-devices)")}
# Only in the add-on's Configuration tab (not the dashboard's Settings): their words from translations/en.yaml
TRANS = yaml.safe_load((ROOT / "rollcall" / "translations" / "en.yaml").read_text())["configuration"]


def cell(s: str) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ").strip()


def default(key: str, v) -> str:
    if SECRET.search(key) and key not in ("ai_provider",):
        return ""
    if isinstance(v, bool):
        return "on" if v else "off"
    if isinstance(v, list):
        return "`[]`" if not v else cell(", ".join(str(x) for x in v))
    if v in (None, ""):
        return ""
    return cell(v)


def table() -> str:
    cfg = yaml.safe_load((ROOT / "rollcall" / "config.yaml").read_text())
    opts = cfg["options"]
    rows, done = [HEAD], set()
    for gkey, gname in S.GROUPS:
        rows.append(f"| **{gname}** | | |\n")
        for skey, g, sname, _about in S.SECTIONS:
            if g != gkey:
                continue
            keys = [k for k, spec in S._SPEC.items() if spec[0] == skey and k in opts]
            for k in keys:
                label, about = S.LABELS.get(k, (k, ""))
                rows.append(f"| `{k}` | {default(k, opts[k])} | **{cell(label)}** ({cell(sname)}). {cell(about)} |\n")
                done.add(k)
    rest = [k for k in opts if k not in done]
    if rest:
        rows.append("| **Other** | | |\n")
        for k in rest:
            t = TRANS.get(k) or {}
            d, about = EXTRA.get(k, (default(k, opts[k]), S.LABELS.get(k, (k, str(t.get("description") or "")))[1]))
            label = S.LABELS.get(k, (str(t.get("name") or k), ""))[0]
            rows.append(f"| `{k}` | {d} | {('**' + cell(label) + '**. ') if label != k else ''}{cell(about)} |\n")
    return "".join(rows)


def main() -> int:
    text = DOCS.read_text(encoding="utf-8")
    i = text.index(HEAD)
    j = text.index("\n\n", i)
    new = text[:i] + table().rstrip("\n") + text[j:]
    if "--check" in sys.argv:
        if new != text:
            print("DOCS.md's Options table is out of date: run python tools/docs_options.py")
            return 1
        return 0
    DOCS.write_text(new, encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
