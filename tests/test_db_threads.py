"""The history database and worker threads (owner, 10 Dec: "Couldn't save 22 check results: bad parameter or other
API misuse"). Pages read history in worker threads (the Overview's week, a device's graphs, the Logs search) while
the monitoring loop saves results; one connection shared between them failed now and then, and those results were
lost. Now the main connection is the loop's alone, a worker thread reads through its own, and a save that fails
keeps its results for the next one.

Run from the repository root:  python3 -m pytest tests/test_db_threads.py
"""
import logging
import sqlite3
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
import eventlogs  # noqa: E402
import main  # noqa: E402
import metrics as metricslib  # noqa: E402


def test_saving_while_worker_threads_read(tmp_path, caplog):
    store = main.Store(tmp_path / "db.sqlite")
    m = metricslib.Metrics(store.db, conn=store.conn)
    el = eventlogs.LogStore(store.db, conn=store.conn)
    m.record("srv01", time.time(), {"cpu": 10.0, "mem": 20.0})
    stop, errors, used = threading.Event(), [], set()

    def reader():
        try:
            while not stop.is_set():
                store.rows("srv01", 0)                                  # the Overview's week
                m.view("srv01", ["cpu", "mem"], "24h", time.time())     # a device's graphs
                el.counts("srv01")
                el.query("srv01", "Application")
                used.add(id(store.conn()))
        except Exception as e:  # noqa: BLE001
            errors.append(repr(e))

    threads = [threading.Thread(target=reader) for _ in range(4)]
    for t in threads:
        t.start()
    caplog.set_level(logging.WARNING)
    saved, t0 = 0, time.time()
    n = 0
    while time.time() - t0 < 3:
        for _ in range(20):
            store.add("srv01", time.time(), True, 1.5)
            n += 1
        saved += store.flush()
        m.record("srv01", time.time(), {"cpu": 11.0})
    stop.set()
    for t in threads:
        t.join(10)
    saved += store.flush()
    assert not errors, errors[:3]
    assert saved == n and not store.pending
    assert store.db.execute("SELECT COUNT(*) FROM checks").fetchone()[0] == n
    assert "Couldn't save" not in caplog.text
    assert id(store.db) not in used                     # the worker threads never touched the loop's connection


def test_a_worker_thread_cant_write(tmp_path):
    store = main.Store(tmp_path / "db.sqlite")
    store.add("srv01", time.time(), True, 1.0)
    got = {}

    def worker():
        got["flushed"] = store.flush()                              # leaves them for the loop
        try:
            store.conn().execute("DELETE FROM checks")
            got["wrote"] = True
        except sqlite3.Error as e:
            got["refused"] = str(e)
    t = threading.Thread(target=worker)
    t.start()
    t.join(10)
    assert got["flushed"] == 0 and "refused" in got and len(store.pending) == 1
    assert store.flush() == 1                                       # the loop's own save


def test_a_failed_save_keeps_its_results(tmp_path, caplog, monkeypatch):
    store = main.Store(tmp_path / "db.sqlite")
    for i in range(22):
        store.add("srv01", 1000.0 + i, True, 1.0)
    real = store.db

    class Broken:
        def __getattr__(self, k):
            return getattr(real, k)

        def __enter__(self):
            return real.__enter__()

        def __exit__(self, *a):
            return real.__exit__(*a)

        def executemany(self, *a):
            raise sqlite3.InterfaceError("bad parameter or other API misuse")
    store.db = Broken()
    caplog.set_level(logging.INFO)
    assert store.flush() == 0 and len(store.pending) == 22
    assert "will try again" in caplog.text
    store.add("srv01", 2000.0, True, 1.0)
    store.db = real
    assert store.flush() == 23                                      # nothing lost, in order
    assert [r[0] for r in real.execute("SELECT ts FROM checks ORDER BY rowid")][:2] == [1000.0, 1001.0]
    assert "Saved the 23 check results that were waiting" in caplog.text
