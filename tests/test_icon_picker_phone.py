"""The device's icon list on a phone (owner, 25 Dec: tapping Icon did nothing on his phone, fine on a desktop). On a
narrow screen the fields stack, and the list opened below "Line under the name", out of sight under the Save bar.

Run from the repository root:  python3 -m pytest tests/test_icon_picker_phone.py
"""
from pathlib import Path

PAGE = (Path(__file__).resolve().parent.parent / "rollcall" / "app" / "web" / "index.html").read_text(encoding="utf-8")


def test_the_list_opens_under_the_icon_button_on_a_phone_and_is_scrolled_to():
    fn = PAGE[PAGE.index('document.getElementById("fIconBtn").addEventListener("click"'):]
    fn = fn[:fn.index("\n});") + 4]
    assert 'matchMedia("(max-width:760px)").matches ? btn.closest(".field") : btn.closest(".iconrow")).after(g)' in fn
    assert 'g.scrollIntoView({block: "nearest"' in fn
    assert "@media (max-width:760px){.iconrow{grid-template-columns:1fr}}" in PAGE   # why: the row stacks at that width
