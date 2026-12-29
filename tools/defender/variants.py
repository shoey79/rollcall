"""Variants of the Windows agent for Defender to scan (a throwaway branch: finding what it flags)."""
import re
from pathlib import Path
src = Path("rollcall/app/agent/RollcallAgent.ps1").read_text(encoding="utf-8")
out = Path("defender-scan"); out.mkdir(exist_ok=True)
def cut(text, start, end):
    i = text.index(start); j = text.index(end, i)
    return text[:i] + text[j:]
(out / "a_full_2128.ps1").write_text(src, encoding="utf-8")
(out / "b_2127.ps1").write_text(Path("tools/defender/agent_2127.ps1").read_text(encoding="utf-8"), encoding="utf-8")
no_token = cut(src, "    static class RcNative", "    // The screen helper:")
(out / "c_no_token.ps1").write_text(no_token, encoding="utf-8")
no_screen = cut(src, "    // The screen helper:", "    public class AgentService : ServiceBase")
(out / "d_no_screen.ps1").write_text(no_screen, encoding="utf-8")
neither = cut(no_token, "    // The screen helper:", "    public class AgentService : ServiceBase")
(out / "e_no_token_no_screen.ps1").write_text(neither, encoding="utf-8")
# the service source alone, as a .cs file
i = src.index("function Get-ServiceSource { return @'") + len("function Get-ServiceSource { return @'") + 1
(out / "f_service_source.cs").write_text(src[i:src.index("\n'@ }", i)], encoding="utf-8")
# only the screen capture and input parts (no token code)
only_input = cut(no_token, "        static bool Grab(", "        static void ReadInput(")
(out / "g_no_token_no_capture.ps1").write_text(only_input, encoding="utf-8")
print("\n".join(sorted(p.name for p in out.iterdir())))
