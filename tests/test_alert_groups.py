"""Alerts, one row per device (#21, Tom's request): a device's worst alert, then "+N more"; and when its agent has
stopped reporting, the rest folded under that alert, with what's from the agent's last report marked as such.
The add-on's own dashboard, with three made-up devices put into its data."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_update_signing_e2e import HAVE_ADDON_DEPS, UI, Addon  # noqa: E402

playwright = pytest.importorskip("playwright.sync_api")

INJECT = """() => {
  const now = data.now, mk = (name, ip) => JSON.parse(JSON.stringify(Object.assign({}, data.hosts[0], {key: 'x-' + name, name, ip, host: ip, status: 'green',
     unreachable: false, maint_until: null, off_schedule: false, check_by: 'ping', services: [], last_change: now - 3600})));
  const svc = (key, label, status, detail, agent, ago) => ({key, label, status, detail, agent, target: '', last_change: now - ago});
  const a = mk('SRV01', '10.0.1.10');
  a.agent = {last_seen: now - 53 * 60};
  a.services = [svc('agent_agent', 'Agent', 'red', 'No report for 53m', true, 38 * 60), svc('rdp', 'Remote Desktop', 'red', '', false, 40 * 60),
    svc('agent_updates', 'Updates', 'amber', 'Reboot pending (Windows Update)', true, 3 * 3600), svc('agent_disk', 'Disk space', 'amber', 'C: 9% free (12 GB)', true, 5 * 3600)];
  a.services[1].target = '10.0.1.10:3389';
  const b = mk('PC01', '10.0.1.20'); b.agent = {last_seen: now - 60};
  b.services = [svc('agent_disk', 'Disk space', 'amber', 'C: 11% free (26 GB)', true, 7200)];
  const c = mk('DC01', '10.0.1.5'); c.agent = {last_seen: now - 60};
  c.services = [svc('agent_time', 'Time', 'amber', 'Clock 4 s off the PDC emulator', true, 600), svc('agent_sysvol', 'SYSVOL', 'amber', 'DFS Replication backlog 12 files', true, 900)];
  data.hosts = [a, b, c]; renderHome();
}"""


@pytest.mark.skipif(not HAVE_ADDON_DEPS, reason="needs the add-on's packages (aiohttp, cryptography)")
def test_alerts_grouped_by_device(tmp_path):
    addon = Addon(tmp_path / "addon").start()
    try:
        with playwright.sync_playwright() as p:
            b = p.chromium.launch()
            pg = b.new_page(viewport={"width": 1150, "height": 900}, extra_http_headers=UI)
            errs = []
            pg.on("pageerror", lambda e: errs.append(str(e)))
            pg.goto(addon.ui + "/")
            pg.wait_for_function("typeof data !== 'undefined' && data && data.hosts", timeout=30000)
            pg.evaluate("() => { window.load = () => {}; }")
            pg.evaluate(INJECT)
            panel = "#home .panel:has(h2:has-text('Alerts'))"
            heads = pg.eval_on_selector_all(f"{panel} .alert .what b", "els => els.map(e => e.textContent)")
            assert heads == ["SRV01", "DC01", "PC01"]                                   # one row each, worst first
            first = pg.inner_text(f"{panel} .alert >> nth=0")
            assert "Agent" in first and "No report" in first                              # the alert the rest are under
            more = pg.inner_text(f"{panel} [data-alertmore] >> nth=0")
            assert "3 more" in more and "Remote Desktop" in more and "agent isn't reporting" in more
            assert "on 3 devices" in pg.inner_text(f"{panel} h2") and "(7)" in pg.inner_text(f"{panel} h2")
            pg.click(f"{panel} [data-alertmore] >> nth=0")
            sub = pg.inner_text(f"{panel} .alertsub")
            assert "Reboot pending (Windows Update) (from the last report, 53m ago)" in sub
            assert "10.0.1.10:3389: down" in sub and "(from the last report" not in sub.split("Updates")[0]  # a port check isn't from a report
            # Clicking a folded alert still opens it (its index in the full list)
            assert pg.evaluate("() => homeAlerts.length") == 7
            pg.click(f"{panel} [data-alertmore] >> nth=0")
            assert pg.locator(f"{panel} .alertsub").count() == 0
            # DC01: two amber alerts, neither folded under the other: just "+1 more"
            assert "1 more: SYSVOL" in pg.inner_text(f"{panel} [data-alertmore] >> nth=1")
            assert "agent isn't reporting" not in pg.inner_text(f"{panel} [data-alertmore] >> nth=1")
            assert not errs, errs
            b.close()
    finally:
        addon.stop()
