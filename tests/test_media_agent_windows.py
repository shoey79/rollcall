"""The Windows agent reading an app on localhost (agent 2.1.9 on): its own functions, against a stand-in SABnzbd on
127.0.0.1. On Windows (GitHub's Windows job) in Windows PowerShell 5.1, which the agent runs in; elsewhere PowerShell 7.
Owner, 25 Dec: on his PC the answers never reached Rollcall, as 5.1 passes a JSON list on as one object. Made-up key.

Run from the repository root:  python3 -m pytest tests/test_media_agent_windows.py
"""
import http.server
import json
import shutil
import subprocess
import sys
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
APP = ROOT / "rollcall" / "app"
sys.path.insert(0, str(APP))
import mediaapps as M  # noqa: E402

KEY = "0123456789abcdef0123456789abcdef"
PS = "powershell" if sys.platform == "win32" else "pwsh"


class Sab(http.server.BaseHTTPRequestHandler):
    seen = []

    def log_message(self, *a):
        pass

    def do_GET(self):
        Sab.seen.append(self.path)
        q = dict(x.split("=", 1) for x in self.path.split("?", 1)[1].split("&"))
        body = ({"version": "4.5.1"} if q.get("mode") == "version" else
                {"queue": {"status": "Downloading", "paused": False, "kbpersec": "1024.0", "noofslots_total": 3}} if q.get("mode") == "queue"
                else {"history": {"slots": []}}) if q.get("apikey") == KEY else {"status": False, "error": "API Key Incorrect"}
        data = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@pytest.mark.skipif(not shutil.which(PS), reason="needs PowerShell")
def test_windows_agent_reads_sabnzbd_on_localhost(tmp_path):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Sab)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.server_address[1]
    Sab.seen = []
    try:
        src = (APP / "agent" / "RollcallAgent.ps1").read_text(encoding="utf-8")
        part = src[src.index("$MediaApps = @{"):src.index("# Rotate the LAPS password now")]
        ans = str(tmp_path / "m.json").replace("'", "''")
        part = part.replace("$MediaAnswersPath = Join-Path $DataPath 'media-answers.json'", f"$MediaAnswersPath = '{ans}'")
        jobs = [{"app": "sabnzbd", "port": port, "base": "", "key": KEY}, {"app": "radarr", "port": 1, "base": "/radarr", "key": KEY}]
        signed = str(tmp_path / "signed.txt").replace("'", "''")
        script = ("function Write-AgentLog($m) { Write-Host $m }\n"
                  "function Test-RollcallSignature([byte[]]$Data, [string]$Signature) { [IO.File]::WriteAllBytes('" + signed + "', $Data); $Signature -eq 'ok' }\n"
                  + part + "\n$mj = '" + json.dumps({"jobs": jobs, "sig": "ok"}) + "' | ConvertFrom-Json\n"
                  "Invoke-MediaJobs $mj 7 \"serial=7`n\"\n"
                  # as the report does: the answers go into the report, which is sent as JSON
                  "$report = [ordered]@{ media = (Get-MediaAnswers) }\n"
                  "Write-Output ('REPORT ' + ($report | ConvertTo-Json -Depth 10 -Compress))\n")
        (tmp_path / "t.ps1").write_text(script, encoding="utf-8-sig")
        p = subprocess.run([PS, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(tmp_path / "t.ps1")],
                           capture_output=True, text=True, timeout=180)
        assert p.returncode == 0, p.stdout + p.stderr
        assert Path(tmp_path / "signed.txt").read_bytes() == M.jobs_text(jobs) + b"serial=7\n"
        line = next(x for x in p.stdout.splitlines() if x.startswith("REPORT "))
        media = json.loads(line[7:])["media"]
        assert isinstance(media, list) and [m["app"] for m in media] == ["sabnzbd", "radarr"], media   # one entry per app
        assert KEY not in (tmp_path / "m.json").read_text(encoding="utf-8-sig")
        d = M.parse_answers("sabnzbd", M.clean_agent_reading(media[0])["answers"], media[0]["ms"])
        assert d["version"] == "4.5.1" and d["queue"]["total"] == 3
        assert "can't connect" in media[1]["answers"]["status"]["error"]       # Radarr not there: said, not dropped
        assert [x.split("&")[0] for x in Sab.seen] == ["/api?mode=version", "/api?mode=queue", "/api?mode=history"]
    finally:
        srv.shutdown()


def test_the_update_swaps_the_script_safely():
    """Owner, 25 Dec: "Cannot create a file when that file already exists", then that agent stopped reporting."""
    src = (APP / "agent" / "RollcallAgent.ps1").read_text(encoding="utf-8")
    fn = src[src.index("function Invoke-AgentUpdate"):src.index("function Get-RunLock")]
    assert '[IO.File]::Replace($new, $dest, "$dest.old", $true)' in fn and "Move-Item -Path $new" not in fn
    assert "never leave it without a script to run" in fn and "if (@(Get-AgentProcess).Count)" in fn
    run = src[src.index("# The update first: an action starts another PowerShell"):]
    assert run.index("Invoke-AgentUpdate $state") < run.index("Start-ActionTask")


class Moved(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path.startswith("/away"):
            self.send_response(302)
            self.send_header("Location", "http://192.168.1.50:8989/x?k=1")
            self.end_headers()
            return
        if not self.path.startswith("/sonarr/"):
            self.send_response(301)
            self.send_header("Location", "/sonarr" + self.path)
            self.end_headers()
            return
        data = json.dumps({"appName": "Sonarr", "version": "4.0.11", "key": self.headers.get("X-Api-Key")}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@pytest.mark.skipif(not shutil.which(PS), reason="needs PowerShell")
def test_windows_agent_follows_redirects_only_on_this_computer(tmp_path):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Moved)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.server_address[1]
    try:
        src = (APP / "agent" / "RollcallAgent.ps1").read_text(encoding="utf-8")
        fn = src[src.index("function Get-LocalAnswer"):src.index("function Invoke-MediaJobs")]
        script = (fn + f"\n$a = Get-LocalAnswer {port} '/api/v3/system/status' 'X-Api-Key' '{KEY}'\n"
                  "Write-Output ('ONE ' + (ConvertTo-Json -InputObject $a -Compress))\n"
                  f"$b = Get-LocalAnswer {port} '/away' 'X-Api-Key' '{KEY}'\n"
                  "Write-Output ('TWO ' + (ConvertTo-Json -InputObject $b -Compress))\n")
        (tmp_path / "r.ps1").write_text(script, encoding="utf-8-sig")
        p = subprocess.run([PS, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(tmp_path / "r.ps1")], capture_output=True, text=True, timeout=120)
        assert p.returncode == 0, p.stdout + p.stderr
        one = json.loads(next(x for x in p.stdout.splitlines() if x.startswith("ONE "))[4:])
        two = json.loads(next(x for x in p.stdout.splitlines() if x.startswith("TWO "))[4:])
        assert one["code"] == 200 and json.loads(one["body"]) == {"appName": "Sonarr", "version": "4.0.11", "key": KEY}
        assert two == {"code": 302, "body": "", "location": "http://192.168.1.50:8989/x"} or \
               (two["code"] == 302 and two["location"] == "http://192.168.1.50:8989/x" and two["body"] == "")
    finally:
        srv.shutdown()
