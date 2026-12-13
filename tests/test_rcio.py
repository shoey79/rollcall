"""Rollcall's own disk reads (owner, 12 Dec: Home Assistant's disk read 200-600 MB/s twice; is it Rollcall?): a minute at
a time, a day kept, a heavy minute put down to what Rollcall was doing."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
import rcio  # noqa: E402


def test_minutes_and_what_it_was_doing(tmp_path):
    counters = [(0, 0)]
    io = rcio.DiskIO(lambda: counters[-1])
    t = 1_800_000_000
    assert io.sample(t) is None                                     # the first reading has nothing to compare with
    counters.append((60 * 1048576, 6 * 1048576))
    row = io.sample(t + 60)
    assert round(row["read"]) == 1048576 and round(row["write"]) == 104858 and row["what"] == []
    with io.doing("compacting the database"):
        counters.append((counters[-1][0] + 60 * 80 * 1048576, counters[-1][1]))
    row = io.sample(t + 120)
    assert row["read"] >= rcio.WARN_BPS and row["what"] == ["compacting the database"]   # put down to it, though it's done
    s = io.summary(t + 120)
    assert s["peak"]["what"] == ["compacting the database"] and len(s["bins"]) == 48 and max(s["bins"]) >= rcio.WARN_BPS


def test_reads_the_real_counters():
    got = rcio.read_proc()
    assert got is None or (got[0] >= 0 and got[1] >= 0)
    p = Path(__file__).parent / "_io_sample.txt"
    p.write_text("rchar: 10\nwchar: 20\nsyscr: 1\nsyscw: 1\nread_bytes: 4096\nwrite_bytes: 8192\ncancelled_write_bytes: 0\n")
    try:
        assert rcio.read_proc(str(p)) == (4096, 8192, 10)
    finally:
        p.unlink()


def test_a_day_with_nothing_from_disk_names_no_peak():
    """1.133 (owner, 13 Dec): every minute read 0 from the disk (the files were in Linux's cache), and the card still
    said "Most in the last day: 0 KB/s at 15:19 while loading the vulnerability lists". Now it says nothing was read
    from the disk itself, and shows what was read in all (mostly from memory)."""
    counters = [(0, 0, 0)]
    io = rcio.DiskIO(lambda: counters[-1])
    t = 1_800_000_000
    io.sample(t)
    with io.doing("loading the vulnerability lists"):
        counters.append((0, 4096, 60 * 30 * 1048576))
    io.sample(t + 60)
    counters.append((0, 8192, counters[-1][2] + 60 * 1024))
    io.sample(t + 120)
    s = io.summary(t + 120)
    assert s["peak"] is None and s["quiet"] is True
    assert round(s["all_peak"]["read"]) == 30 * 1048576 and s["all_peak"]["what"] == ["loading the vulnerability lists"]
