"""The chosen action's button is on the bar at the bottom of the Actions window, beside Close (1.149, owner 30 Dec).

Run from the repository root:  python3 -m pytest tests/test_actions_footer.py
"""
from pathlib import Path

PAGE = (Path(__file__).resolve().parent.parent / "rollcall" / "app" / "web" / "index.html").read_text(encoding="utf-8")


def test_button_on_the_bar():
    assert '<button id="actClose">Close</button><span id="actGoSlot"></span>' in PAGE
    assert 'slot.innerHTML = ` <button type="button" class="primary" id="actSend">' in PAGE
    assert 'document.getElementById("actDlg").addEventListener("click", async e => {' in PAGE   # its clicks still work
    assert 'class="primary" id="actSend">${esc(it.label)}</button></div>`' not in PAGE           # not in the body as well
