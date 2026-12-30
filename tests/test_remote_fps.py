"""Faster remote screens (1.147, owner 29 Dec: "can it go higher than 1fps?"): Windows service 1.9.6 sends about 15
pictures a second, after the first only the parts that changed; Rollcall passes them on, checked, and the page draws
them where they belong."""
import asyncio
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
sys.path.insert(0, str(ROOT / "tests"))
import remote as R  # noqa: E402

PS = (ROOT / "rollcall" / "app" / "agent" / "RollcallAgent.ps1").read_text(encoding="utf-8")
PAGE = (ROOT / "rollcall" / "app" / "web" / "index.html").read_text(encoding="utf-8")


def test_what_may_pass():
    dk = {"kind": "desktop"}
    ok = {"type": "remote_patch", "w": 1920, "h": 1080, "pw": 1600, "ph": 900, "p": [[0, 0, 64, 64, "AAAA"], [1536, 832, 64, 68, "BBBB"]]}
    assert R.clean_out(dk, ok) == {"t": "patch", "w": 1920, "h": 1080, "pw": 1600, "ph": 900, "p": ok["p"]}
    assert R.clean_out({"kind": "shell"}, ok) is None
    assert R.clean_out(dk, {**ok, "p": [[1590, 0, 64, 64, "A"]]}) is None            # outside the picture
    assert R.clean_out(dk, {**ok, "p": [[0, 0, 64, 64]]}) is None
    assert R.clean_out(dk, {**ok, "p": [[0, 0, 64, 64, "A" * (R.FRAME_MAX + 1)]]}) is None
    assert R.clean_out(dk, {**ok, "p": []}) is None and R.clean_out(dk, {**ok, "pw": 0}) is None


def _fn(name_start, end_marker):
    i = PS.index(name_start)
    return PS[i:PS.index(end_marker, i)]


@pytest.mark.skipif(not shutil.which("mcs") or not shutil.which("mono"), reason="needs mono")
def test_only_the_changed_parts(tmp_path):
    body = PS[PS.index("        const int Tile = 64;"):PS.index("        static System.Drawing.Bitmap cap;")]
    prog = """using System; using System.IO; using System.Text; using System.Drawing; using System.Runtime.InteropServices;
class T {
""" + body + """
  static void Main() {
    System.Drawing.Imaging.ImageCodecInfo jpg = null;
    foreach (var c in System.Drawing.Imaging.ImageCodecInfo.GetImageEncoders()) if (c.MimeType == "image/jpeg") jpg = c;
    var ep = new System.Drawing.Imaging.EncoderParameters(1); ep.Param[0] = new System.Drawing.Imaging.EncoderParameter(System.Drawing.Imaging.Encoder.Quality, 55L);
    var a = new Bitmap(300, 200, System.Drawing.Imaging.PixelFormat.Format32bppRgb);
    using (var g = Graphics.FromImage(a)) g.Clear(Color.White);
    int[] p0 = Pixels(a);
    Console.WriteLine("same:" + (Changes(a, Pixels(a), p0, 300, 200, jpg, ep, 1920, 1280) == ""));
    a.SetPixel(70, 10, Color.Black); a.SetPixel(140, 10, Color.Black); a.SetPixel(299, 199, Color.Black);
    string u = Changes(a, Pixels(a), p0, 300, 200, jpg, ep, 1920, 1280);
    string[] f = u.Split(' ');
    var sb = new StringBuilder(f[0] + " " + f[1] + " " + f[2] + " " + f[3] + " " + f[4]);
    for (int i = 5; i + 4 < f.Length; i += 5) sb.Append(" [" + f[i] + "," + f[i+1] + "," + f[i+2] + "," + f[i+3] + "," + (Convert.FromBase64String(f[i+4])[0] == 0xFF) + "]");
    Console.WriteLine("parts:" + sb);
    using (var g = Graphics.FromImage(a)) g.Clear(Color.Red);
    Console.WriteLine("most:" + (Changes(a, Pixels(a), p0, 300, 200, jpg, ep, 1920, 1280) == null));
  }
}"""
    (tmp_path / "t.cs").write_text(prog)
    c = subprocess.run(["mcs", "-nologo", f"-out:{tmp_path / 't.exe'}", "-r:System.Drawing.dll", str(tmp_path / "t.cs")], capture_output=True, text=True, timeout=120)
    assert c.returncode == 0, c.stdout[-2000:]
    r = subprocess.run(["mono", str(tmp_path / "t.exe")], capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stderr[-2000:]
    out = dict(ln.split(":", 1) for ln in r.stdout.strip().splitlines())
    assert out["same"] == "True" and out["most"] == "True"
    # x 70 and 140 are tiles 1 and 2 of the top row (run together, 64..192); 299,199 is the last tile (256..300, 192..200)
    assert out["parts"] == "U 1920 1280 300 200 [64,0,128,64,True] [256,192,44,8,True]", out["parts"]


def test_service_and_page():
    assert 'next = DateTime.UtcNow.AddMilliseconds(66);' in PS and 'r["type"] = "remote_patch"' in PS
    assert 'Version = "1.9.13"' in PS and "$ServiceVersion = '1.9.13'" in PS
    assert '<canvas id="rcImg"' in PAGE and 'm.t === "patch"' in PAGE and "function rcDraw(" in PAGE and 'id="rcRate"' in PAGE


def test_a_patch_reaches_the_page(tmp_path):
    import aiohttp
    from test_agent_service import _setup
    addon, tok, base, auth, reply, UI, call = _setup(tmp_path, https=True)
    try:
        call(addon.agent_url + "/agent/report", {**base, "agent_version": "2.1.33", "checks": {}}, auth)
        hkey = next(h for h in addon.api("/api/status")["hosts"] if h["name"] == "SRV01")["key"]
        addon.api("/api/settings", {"values": {"remote_control": True}}, "POST")

        async def scenario():
            async with aiohttp.ClientSession() as s:
                ws = await s.ws_connect(f"wss://127.0.0.1:{addon.https_port}/agent/live", headers=auth, ssl=False)
                await ws.send_json({"type": "hello", "service": "1.9.6", "agent": "2.1.33"})
                await asyncio.sleep(0.5)
                st, raw = await asyncio.to_thread(call, addon.ui + "/api/remote", {"key": hkey, "kind": "desktop"}, UI, "POST")
                sid = json.loads(raw)["sid"]
                assert (await ws.receive_json(timeout=5))["type"] == "remote_open"
                page = await s.ws_connect(addon.ui.replace("http", "ws") + f"/api/remote/{sid}/ws", headers=UI)
                await ws.send_json({"type": "remote_ready", "sid": sid, "note": "x"})
                p = [[64, 0, 128, 64, "/9j/AA=="], [256, 192, 44, 8, "/9j/AB=="]]
                await ws.send_json({"type": "remote_patch", "sid": sid, "w": 1920, "h": 1080, "pw": 1600, "ph": 900, "p": p})
                got = [await page.receive_json(timeout=5) for _ in range(2)]
                assert got[1] == {"t": "patch", "w": 1920, "h": 1080, "pw": 1600, "ph": 900, "p": p}
                await ws.close()
        asyncio.run(scenario())
    finally:
        addon.stop()


def test_which_screen():
    """Owner, 29 Dec: "an option to select which screen is active"; full screen keeps the buttons; Keyboard on touch only."""
    dk = {"kind": "desktop", "sid": "s1"}
    assert R.clean_in(dk, {"t": "scr", "n": 1}) == {"type": "remote_in", "sid": "s1", "ev": {"t": "scr", "n": 1}}
    assert R.clean_in(dk, {"t": "scr", "n": -1})["ev"]["n"] == -1
    assert R.clean_in(dk, {"t": "scr", "n": 16}) is None and R.clean_in(dk, {"t": "scr", "n": True}) is None
    assert R.clean_out(dk, {"type": "remote_screens", "screens": "-1 1920,1080;2560,1440"}) == {"t": "screens", "pick": -1, "sizes": [[1920, 1080], [2560, 1440]]}
    assert R.clean_out(dk, {"type": "remote_screens", "screens": "0 1920,1080"})["pick"] == 0
    assert R.clean_out(dk, {"type": "remote_screens", "screens": "<b>"}) is None
    assert 'if (Str(ev, "t") == "scr") { pick = (int)Num(ev, "n");' in PS and 'RemoteSend(rs.Sid, "remote_screens", "screens"' in PS
    assert 'document.querySelector("#rcDlg form")' in PAGE and "requestFullscreen" in PAGE and "function rcScreensPaint()" in PAGE
    assert "${RC_TOUCH() ? `<button type=\"button\" data-rckbd>Keyboard</button> ` : \"\"}" in PAGE
    assert "object-fit:contain" in PAGE and "const dw = cw * k" in PAGE



def test_quality_through_rollcall():
    """Owner, 29 Dec: "adjust the compression/quality etc based on the link quality ... also an option to select quality
    manually": updates are numbered, the page says which it has drawn, and picks Auto or a level."""
    dk = {"kind": "desktop", "sid": "s1"}
    assert R.clean_in(dk, {"t": "ack", "n": 42})["ev"] == {"t": "ack", "n": 42}
    assert R.clean_in(dk, {"t": "q", "v": -1})["ev"] == {"t": "q", "v": -1} and R.clean_in(dk, {"t": "q", "v": 4})["ev"]["v"] == 4
    assert R.clean_in(dk, {"t": "q", "v": 5}) is None and R.clean_in(dk, {"t": "ack", "n": -1}) is None
    assert R.clean_out(dk, {"type": "remote_frame", "jpg": "AA", "w": 10, "h": 10, "n": 7})["n"] == 7
    assert "n" not in R.clean_out(dk, {"type": "remote_frame", "jpg": "AA", "w": 10, "h": 10, "n": True})
    assert R.clean_out(dk, {"type": "remote_quality", "quality": "-1 2"}) == {"t": "quality", "mode": -1, "level": 2}
    assert R.clean_out(dk, {"type": "remote_quality", "quality": "9 9"}) is None
    assert 'rcSend({t: "ack", n: RC.drawn})' in PAGE and "function rcQualityPaint()" in PAGE and 'id="rcQual"' in PAGE


@pytest.mark.skipif(not shutil.which("mcs") or not shutil.which("mono"), reason="needs mono")
def test_held_back_while_the_page_is_behind(tmp_path):
    i = PS.index("        static readonly object flow = new object();")
    j = PS.index("        static System.Drawing.Rectangle shown, virt;")
    body = PS[i:j]
    prog = """using System; using System.Collections.Generic; using System.Threading;
class T {
""" + body + """
  static void Main() {
    Console.WriteLine("before any ack: " + Congested());
    Sent(100); Console.WriteLine("never answered: " + Congested());
    Acked(1); Console.WriteLine("answered: " + Congested());
    Sent(700 * 1024); Console.WriteLine("too much on its way: " + Congested());
    Acked(2); Sent(10); Thread.Sleep(1100); Console.WriteLine("not drawn for a second: " + Congested());
    Acked(3); Console.WriteLine("caught up: " + Congested() + " " + rttN);
  }
}"""
    (tmp_path / "t.cs").write_text(prog)
    c = subprocess.run(["mcs", "-nologo", f"-out:{tmp_path / 't.exe'}", str(tmp_path / "t.cs")], capture_output=True, text=True, timeout=120)
    assert c.returncode == 0, c.stdout[-2000:]
    out = subprocess.run(["mono", str(tmp_path / "t.exe")], capture_output=True, text=True, timeout=60).stdout.splitlines()
    assert out == ["before any ack: False", "never answered: False", "answered: False", "too much on its way: True",
                   "not drawn for a second: True", "caught up: False 3"], out


def test_pictures_dont_wait_for_input():
    """Owner, 29 Dec: "if I don't keep moving the mouse, nothing refreshes": the helper reads input and writes pictures on
    one pipe from two threads, and on a synchronous handle Windows runs one at a time, so a write waited for the read."""
    assert 'new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous)' in PS


@pytest.mark.skipif(not shutil.which("mcs") or not shutil.which("mono"), reason="needs mono")
def test_black_wallpaper_with_icons_isnt_blank(tmp_path):
    """Owner, 29 Dec: a black desktop with a couple of icons was called "The picture is blank"."""
    i = PS.index("        static bool Blank(int[] px)")
    body = PS[i:PS.index("\n        }\n", i) + 11]
    prog = "using System;\nclass T {\n" + body + """
  static void Main() {
    int w = 1600, h = 900; int[] px = new int[w * h];
    Console.WriteLine(Blank(px));
    for (int y = 100; y < 132; y++) for (int x = 300; x < 332; x++) if ((x + y) % 9 == 0) px[y * w + x] = 0x3A6EA5;   // a small icon, sparse
    Console.WriteLine(Blank(px));
  }
}"""
    (tmp_path / "t.cs").write_text(prog)
    c = subprocess.run(["mcs", "-nologo", f"-out:{tmp_path / 't.exe'}", str(tmp_path / "t.cs")], capture_output=True, text=True, timeout=120)
    assert c.returncode == 0, c.stdout[-2000:]
    assert subprocess.run(["mono", str(tmp_path / "t.exe")], capture_output=True, text=True, timeout=60).stdout.split() == ["True", "False"]


def test_screen_helper_is_dpi_aware():
    # 1.9.11 (owner, 30 Dec: a laptop's sign-in screen off centre and cut off): real pixels at 125% scaling and the like
    i = PS.index("public static void Run(string name, string by)")
    body = PS[i:i + 1500]
    assert body.index("SetProcessDpiAwarenessContext(new IntPtr(-4))") < body.index("new NamedPipeClientStream")
