"""Sound through a remote screen session (1.149, owner 30 Dec: "How difficult would it be to get Audio passing through
the remote session?"; "give it a go for Windows and Linux"): what's playing on the speakers, only while the page asks,
16-bit mono at 16 kHz a tenth of a second at a time. Windows service 1.9.12, Linux agent 2.0.9. Made-up names only.

Run from the repository root:  python3 -m pytest tests/test_remote_sound.py
"""
import base64
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
sys.path.insert(0, str(ROOT / "tests"))
import remote as R  # noqa: E402

APP = ROOT / "rollcall" / "app"
PS = (APP / "agent" / "RollcallAgent.ps1").read_text(encoding="utf-8")
PAGE = (APP / "web" / "index.html").read_text(encoding="utf-8")


def _s(kind="desktop"):
    return R.new_session("k1", "a1", kind, "admin", "u1", "ws")


def test_rollcall_passes_only_sound_it_expects():
    s = _s()
    assert R.clean_in(s, {"t": "snd", "on": True})["ev"] == {"t": "snd", "on": True}
    assert R.clean_in(s, {"t": "snd", "on": "yes"}) is None
    pcm = base64.b64encode(b"\0\1" * 1600).decode()
    assert R.clean_out(s, {"type": "remote_audio", "pcm": pcm, "rate": 16000}) == {"t": "audio", "pcm": pcm, "rate": 16000}
    assert R.clean_out(s, {"type": "remote_audio", "pcm": pcm, "rate": 44100}) is None          # not a rate it sends
    assert R.clean_out(s, {"type": "remote_audio", "pcm": "<script>", "rate": 16000}) is None
    assert R.clean_out(s, {"type": "remote_audio", "pcm": "A" * (R.AUDIO_MAX + 4), "rate": 16000}) is None
    assert R.clean_out(_s("shell"), {"type": "remote_audio", "pcm": pcm, "rate": 16000}) is None  # a command line has none
    s["snd"] = True
    assert R.log_entry(s)["sound"] is True and "sound" not in R.log_entry(_s())


def test_windows_helper_and_service():
    assert "$ServiceVersion = '1.9.12'" in PS and 'Version = "1.9.12"' in PS and "$AgentVersion = '2.1.42'" in PS
    i = PS.index("static void Sound(StreamWriter w)")
    body = PS[i:PS.index("static void Banner(string by)", i)]
    assert "0x00020000" in body                       # loopback: what's playing, from the speakers' output
    assert "eCapture" not in body and "GetDefaultAudioEndpoint(0, 0," in body   # the render (output) device, never a microphone
    assert 'Send(w, "A " + Convert.ToBase64String(bytes))' in body
    assert 'if (Str(ev, "t") == "snd")' in PS and ', and can hear its sound"' in PS
    assert 'line.StartsWith("A ")' in PS and 'r["type"] = "remote_audio"' in PS


@pytest.mark.skipif(not shutil.which("python3"), reason="needs python3")
def test_linux_agent_sends_what_parec_records(tmp_path, monkeypatch):
    from test_linux_service import _load
    mod = _load(tmp_path)
    assert mod.AGENT_VERSION == "2.0.9"
    bindir = tmp_path / "bin"
    bindir.mkdir()
    fake = bindir / "parec"   # a stand-in: a quarter of a second of a made-up tone, then it ends
    fake.write_text("#!/usr/bin/env python3\nimport sys\nsys.stdout.buffer.write(bytes(range(256)) * 25)\nsys.stdout.flush()\n")
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bindir}:{os.environ['PATH']}")
    told = []
    lv = mod.Live()
    sent = []
    lv.send = lambda m: sent.append(m)
    rs = mod.RemoteSession(lv, "s" * 32, "desktop", "Admin")
    rs.tell_users = lambda text: told.append(text)
    rs.x = (":0", "", "root", "0")
    rs.input({"ev": {"t": "snd", "on": True}})
    end = time.time() + 10
    while len([m for m in sent if m["type"] == "remote_audio"]) < 2 and time.time() < end:
        time.sleep(0.05)
    audio = [m for m in sent if m["type"] == "remote_audio"]
    assert len(audio) == 2 and all(len(base64.b64decode(m["pcm"])) == 3200 and m["rate"] == 16000 for m in audio)
    assert told == ["Admin (IT) can now hear this computer's sound through Rollcall."]
    end = time.time() + 5
    while not any(m["type"] == "remote_note" for m in sent) and time.time() < end:
        time.sleep(0.05)
    assert any(m["type"] == "remote_note" and m["note"].startswith("No sound") for m in sent)   # it ended: the page is told
    rs.input({"ev": {"t": "snd", "on": False}})
    rs.close()


def test_linux_agent_without_parec(tmp_path, monkeypatch):
    from test_linux_service import _load
    mod = _load(tmp_path)
    monkeypatch.setattr(mod.shutil, "which", lambda n: None)
    lv = mod.Live()
    sent = []
    lv.send = lambda m: sent.append(m)
    rs = mod.RemoteSession(lv, "s" * 32, "desktop", "Admin")
    rs.x = (":0", "", "user1", "1000")
    rs.sound(True)
    assert sent == [{"type": "remote_note", "note": "No sound: it needs parec (e.g. apt install pulseaudio-utils)", "sid": "s" * 32}]


@pytest.mark.skipif(not shutil.which("node"), reason="needs node")
def test_page_plays_it_in_order():
    i = PAGE.index("function rcPlay(m) {")
    js = PAGE[i:PAGE.index("\n}\n", i) + 3] + r"""
function rcB64(b) { return Uint8Array.from(Buffer.from(b, "base64")); }
let t = 0; const started = [];
const RC = {snd: true, sndAt: 0, actx: {get currentTime() { return t; }, destination: {},
  createBuffer(c, n, r) { const d = new Float32Array(n); return {duration: n / r, getChannelData: () => d, data: d}; },
  createBufferSource() { return {connect() {}, start(at) { started.push(+at.toFixed(3)); }}; }}};
const pcm = Buffer.alloc(3200); pcm.writeInt16LE(16384, 0);
rcPlay({pcm: pcm.toString("base64"), rate: 16000}); rcPlay({pcm: pcm.toString("base64"), rate: 16000});
t = 5; rcPlay({pcm: pcm.toString("base64"), rate: 16000});
console.log(JSON.stringify(started));
"""
    out = subprocess.run(["node", "-e", js], capture_output=True, text=True, timeout=30)
    assert out.returncode == 0, out.stderr
    assert out.stdout.strip() == "[0.2,0.3,5.2]"   # a fifth of a second behind, end to end; afresh after falling behind
    assert 'data-rcsnd aria-pressed="false"' in PAGE and "rcSend({t: \"snd\", on: false})" in PAGE
