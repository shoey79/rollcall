"""History writes (security and performance review of 1.112.2, P-01): each check result used to be its own commit.
The database is now in WAL mode, and a device's results are saved together in one transaction: all or none, and a
write cut off part-way leaves the database as it was."""
import os
import signal
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
import main  # noqa: E402


def count(path):
    con = sqlite3.connect(path)
    try:
        return con.execute("SELECT COUNT(*) FROM checks").fetchone()[0]
    finally:
        con.close()


def test_wal_and_one_transaction_per_batch(tmp_path):
    db = tmp_path / "h.db"
    st = main.Store(db)
    assert st.db.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
    assert st.db.execute("PRAGMA synchronous").fetchone()[0] == 1          # NORMAL, not OFF
    now = time.time()
    for i in range(20):
        st.add("srv01", now + i, True, 1.5)
        st.add("srv01__http", now + i, i % 2, None)
    assert count(db) == 0                                                    # waiting, not yet saved
    assert len(st.rows("srv01", now - 1)) == 20                              # but anything reading sees them
    assert count(db) == 40
    commits = []
    st.db.set_trace_callback(lambda q: commits.append(q) if q.strip().upper().startswith("COMMIT") else None)
    for i in range(30):
        st.add("srv02", now + i, True, 2.0)
    assert st.flush() == 30 and len(commits) == 1                            # one commit for the lot
    assert st.flush() == 0
    st.db.set_trace_callback(None)
    # Too many waiting (a long stall): saved straight away
    st.MAX_PENDING = 10
    for i in range(10):
        st.add("srv03", now + i, True, None)
    assert not st.pending and count(db) == 80


def test_a_failed_batch_saves_none_of_it(tmp_path):
    db = tmp_path / "h.db"
    st = main.Store(db)
    now = time.time()
    st.add("srv01", now, True, 1.0)
    st.flush()
    st.add("srv01", now + 1, True, 1.0)
    st.add("srv01", now + 2, True, 1.0)
    st.pending.append((None, now + 3, 1, None))                              # breaks the NOT NULL rule part-way
    st.add("srv01", now + 4, True, 1.0)
    assert st.flush() == 0
    assert count(db) == 1                                                    # the two before it weren't kept either
    assert st.db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    st.add("srv01", now + 5, True, 1.0)                                      # and it carries on
    assert st.flush() == 1 and count(db) == 2


WRITER = r"""
import sys, time
sys.path.insert(0, sys.argv[2])
import main
st = main.Store(__import__("pathlib").Path(sys.argv[1]))
print("ready", flush=True)
n = 0
while True:
    for i in range(500):
        st.add("srv%02d" % (i % 50), time.time(), i % 3 != 0, 1.0)
    st.flush()
    n += 1
"""


def test_a_write_cut_off_part_way_leaves_whole_batches(tmp_path):
    """The add-on killed outright (power cut, kill -9) in the middle of saving: reopened, the database is sound and
    holds whole batches only."""
    db = tmp_path / "h.db"
    env = {**os.environ, "PM_DB": str(db)}
    for attempt in range(3):
        p = subprocess.Popen([sys.executable, "-c", WRITER, str(db), str(ROOT / "rollcall" / "app")], stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL, text=True, env=env, cwd=tmp_path)
        assert p.stdout.readline().strip() == "ready"
        time.sleep(0.4 + attempt * 0.13)
        p.send_signal(signal.SIGKILL)
        p.wait()
        st = main.Store(db)                                                  # opening it recovers from the WAL
        assert st.db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        n = st.db.execute("SELECT COUNT(*) FROM checks").fetchone()[0]
        assert n > 0 and n % 500 == 0, n                                     # never part of a batch
        st.db.close()


def test_close_saves_what_is_waiting(tmp_path):
    db = tmp_path / "h.db"
    st = main.Store(db)
    st.add("srv01", time.time(), True, 1.0)
    st.close()
    assert count(db) == 1
    wal = Path(str(db) + "-wal")
    assert not wal.exists() or wal.stat().st_size == 0                      # folded back into the database


def test_service_checks_share_one_limit(tmp_path, monkeypatch):
    """Security and performance review, P-02: 200 devices with 3 port checks each, all due together, never run more
    than the limit at once, and still all finish."""
    import asyncio
    sys.path.insert(0, str(ROOT / "tests"))
    from test_ip_change_and_acks import monitor
    hosts = [{"id": f"pc{i:03d}", "name": f"PC{i:03d}", "host": f"10.0.{i // 250}.{i % 250 + 1}", "checks": ["tcp:22", "tcp:80", "tcp:443"]}
             for i in range(200)]
    m, _ = monitor(tmp_path, monkeypatch, hosts)
    m.opts["service_concurrency"] = 16
    m.probe_sem = asyncio.Semaphore(m._probe_limit())
    done = []

    async def fake_tcp(ip, port, timeout):
        await asyncio.sleep(0.02)
        done.append((ip, port))
        return True, 1.0, ""
    monkeypatch.setattr(main, "tcp_check", fake_tcp)
    for h in m.hosts.values():
        h.ip = h.host

    async def go():
        m.probe_sem = asyncio.Semaphore(m._probe_limit())   # made in this event loop
        t = time.time()
        await asyncio.gather(*(m.check_services(h, time.time()) for h in m.hosts.values()))
        return time.time() - t
    took = asyncio.run(go())
    assert len(done) == 600 and m.probes_peak == 16 and m.probes_now == 0
    assert took < 600 * 0.02 / 16 * 3                                       # queued, not stuck
    assert all(s.status == main.GREEN for h in m.hosts.values() for s in h.services)
    # The setting is kept within 8 to 512
    for v, want in ((2, 8), (10_000, 512), ("x", 64), (None, 64), (100, 100)):
        m.opts["service_concurrency"] = v
        assert m._probe_limit() == want


def test_sensitive_files_are_owner_only(tmp_path):
    """Security and performance review, S-03: the agents' file (enrolment key, token hashes) and the rest are made
    0600 from the start, whatever the umask, and what's already there is put right at start-up."""
    import stat
    import agents as agentlib
    import privfile
    old = os.umask(0o022)
    try:
        st = agentlib.AgentStore(tmp_path / "agents.json", tmp_path / "reports")
        st.save()
        st.save_report("a1", {"hostname": "PC01"})
        mode = lambda p: stat.S_IMODE(os.stat(p).st_mode)  # noqa: E731
        assert mode(tmp_path / "agents.json") == 0o600 and mode(tmp_path / "reports" / "a1.json") == 0o600
        # A leftover temporary file readable by others doesn't pass its mode on
        (tmp_path / "x.json.tmp").write_text("old")
        os.chmod(tmp_path / "x.json.tmp", 0o644)
        privfile.write(tmp_path / "x.json", "{}")
        assert mode(tmp_path / "x.json") == 0o600 and (tmp_path / "x.json").read_text() == "{}"
        # Already there, readable by others: put right
        (tmp_path / "sub").mkdir(mode=0o755)
        (tmp_path / "sub" / "hosts.json").write_text("[]")
        os.chmod(tmp_path / "sub" / "hosts.json", 0o644)
        os.symlink(tmp_path / "sub" / "hosts.json", tmp_path / "link.json")
        assert privfile.tighten(tmp_path) >= 2
        assert mode(tmp_path / "sub") == 0o700 and mode(tmp_path / "sub" / "hosts.json") == 0o600 and mode(tmp_path) == 0o700
        assert privfile.tighten(tmp_path) == 0
    finally:
        os.umask(old)


def test_request_bodies_are_capped_except_the_import_stream(tmp_path, monkeypatch):
    """Security and performance review: the dashboard took request bodies of up to 512 MB everywhere, for the sake of
    imports. Now 4 MB, while an export still streams in (to disk) past that."""
    import asyncio
    from aiohttp.test_utils import TestClient, TestServer
    sys.path.insert(0, str(ROOT / "tests"))
    from test_roles import AS, HA
    from test_ip_change_and_acks import monitor
    m, _ = monitor(tmp_path, monkeypatch, [])
    monkeypatch.setattr(main, "DB_PATH", tmp_path / "ping_monitor.db")
    opts = {**main.DEFAULTS, "ingress_only": False}
    app = main.build_app(m, main.Access(opts, HA()), None)

    async def go():
        async with TestClient(TestServer(app)) as c:
            big = b'{"name": "' + b"x" * (5 * 1024 * 1024) + b'"}'
            r = await c.post("/api/hosts", data=big, headers={**AS["admin"], "Content-Type": "application/json"})
            assert r.status == 413
            r = await c.post("/api/import", data=b"PK" + b"\0" * (6 * 1024 * 1024), headers={**AS["admin"], "Content-Type": "application/zip"})
            assert r.status != 413          # streamed to disk; refused for not being an export, not for its size
    asyncio.run(go())


def test_prune_deletes_by_row_number_up_to_the_cut(tmp_path):
    """Security and performance review, P-04: the hourly prune scanned the whole table. It now finds where the rows to
    keep start and deletes before that, no index needed; nothing newer goes, and an old row added late goes later."""
    st = main.Store(tmp_path / "h.db")
    for i in range(100):
        st.add("srv01", 1000 + i, True, None)
    st.add("srv01", 500, True, None)                                         # an old one, added late
    st.flush()
    st.prune(1050)
    left = [r[0] for r in st.db.execute("SELECT ts FROM checks ORDER BY rowid")]
    assert left[:-1] == [float(x) for x in range(1050, 1100)] and left[-1] == 500
    st.prune(2000)                                                           # nothing to keep: all of it
    assert st.db.execute("SELECT COUNT(*) FROM checks").fetchone()[0] == 0
    st.prune(3000)                                                           # empty: fine
