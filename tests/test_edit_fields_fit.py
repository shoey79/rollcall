"""The Edit window's boxes keep to their column (1.149, owner 30 Dec: Management controller and Checked from overhung,
with a scroll bar): a list is as wide as its longest choice unless the grid and fields allow it to shrink.

Run from the repository root:  python3 -m pytest tests/test_edit_fields_fit.py
"""
from pathlib import Path

PAGE = (Path(__file__).resolve().parent.parent / "rollcall" / "app" / "web" / "index.html").read_text(encoding="utf-8")


def test_fields_shrink_to_their_column():
    assert ".fields{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);" in PAGE
    assert ".fields{grid-template-columns:minmax(0,1fr)}" in PAGE
    assert "font-weight:600;min-width:0}" in PAGE and ".field select{min-width:0;max-width:100%;" in PAGE
