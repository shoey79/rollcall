"""Deleting old rows a batch at a time, so a big clean-up never holds Rollcall up.

One DELETE of millions of rows held the whole add-on (page and agents) for minutes, and a restart rolled it back and
started it again. Here each batch is committed, so progress is kept, and the caller can let other work run between
batches. Rows go in as they happen, so the old ones are the first rows: find where the ones to keep start (a few rows
in, not a scan of the table) and delete up to there by row number, oldest first."""
from __future__ import annotations

import sqlite3
from typing import Iterator

BATCH = 5000


def steps(db: sqlite3.Connection, table: str, before: float, batch: int = BATCH) -> Iterator[int]:
    """Delete rows of `table` older than `before`, one committed batch per step; yields how many each step deleted."""
    first = db.execute(f"SELECT rowid FROM {table} WHERE ts >= ? ORDER BY rowid LIMIT 1", (before,)).fetchone()
    upto = first[0] if first else None
    while True:
        if upto is None:
            sql = f"DELETE FROM {table} WHERE rowid IN (SELECT rowid FROM {table} WHERE ts < ? ORDER BY rowid LIMIT ?)"
            args: tuple = (before, batch)
        else:
            sql = (f"DELETE FROM {table} WHERE rowid IN (SELECT rowid FROM {table} WHERE rowid < ? AND ts < ?"
                   " ORDER BY rowid LIMIT ?)")
            args = (upto, before, batch)
        n = db.execute(sql, args).rowcount
        db.commit()
        yield n
        if n < batch:
            return


def prune(db: sqlite3.Connection, table: str, before: float, batch: int = BATCH) -> int:
    """All the steps at once (for callers that aren't in the event loop)."""
    return sum(steps(db, table, before, batch))
