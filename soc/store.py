"""SQLite storage and the search language used for hunting."""
from __future__ import annotations

import json
import re
import shlex
import sqlite3
import threading
from pathlib import Path

from .parsers import FIELDS

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY, ts REAL, source TEXT, host TEXT, user TEXT, src_ip TEXT, dst_ip TEXT,
  dst_port INTEGER, action TEXT, outcome TEXT, process TEXT, parent TEXT, command TEXT, path TEXT, status INTEGER, domain TEXT, bytes INTEGER, raw TEXT);
CREATE INDEX IF NOT EXISTS by_time ON events (ts);
CREATE INDEX IF NOT EXISTS by_host ON events (host, ts);
CREATE INDEX IF NOT EXISTS by_user ON events (user, ts);
CREATE INDEX IF NOT EXISTS by_source ON events (src_ip, ts);
CREATE TABLE IF NOT EXISTS alerts (id INTEGER PRIMARY KEY, incident INTEGER, rule TEXT, title TEXT, severity TEXT, technique TEXT,
  tactic TEXT, first REAL, last REAL, entities TEXT, event_ids TEXT, reason TEXT);
CREATE TABLE IF NOT EXISTS incidents (id INTEGER PRIMARY KEY, title TEXT, severity TEXT, first REAL, last REAL, score REAL, factors TEXT,
  features TEXT, entities TEXT, status TEXT DEFAULT 'open', verdict TEXT, note TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS audit (id INTEGER PRIMARY KEY, ts REAL, incident INTEGER, change TEXT);
"""

NUMBERS = {"dst_port", "status", "bytes"}
TERM = re.compile(r"^(\w+)(!=|>=|<=|=|>|<)(.*)$", re.S)


class QueryError(ValueError):
    pass


def compile_query(text: str) -> tuple[str, list]:
    """`user=omar action=login src_ip=10.0.* bytes>5000 "powershell"` becomes a parameterised WHERE clause.

    Column names are checked against a fixed list and every value is bound, so a search cannot change the statement.
    """
    try:
        parts = shlex.split(text)
    except ValueError as error:
        raise QueryError("A quotation mark is not closed.") from error
    clauses, values = [], []
    for part in parts:
        match = TERM.match(part)
        if not match:
            clauses.append("raw LIKE ? ESCAPE '\\'")
            values.append("%" + like(part) + "%")
            continue
        name, op, value = match.groups()
        if name not in FIELDS or name in ("raw", "ts"):
            raise QueryError(f"There is no field called {name}. Try host, user, src_ip, action, outcome or command.")
        if name in NUMBERS:
            if not value.isdigit():
                raise QueryError(f"{name} needs a number.")
            clauses.append(f"{name} {op} ?")
            values.append(int(value))
        elif op not in ("=", "!="):
            raise QueryError(f"{op} only works with {', '.join(sorted(NUMBERS))}.")
        else:
            clauses.append(f"COALESCE({name}, '') {'NOT ' if op == '!=' else ''}LIKE ? ESCAPE '\\'")
            values.append(like(value).replace("*", "%"))
    return " AND ".join(clauses) or "1", values


def like(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


class Store:
    def __init__(self, path: Path | str = ":memory:"):
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)
        self.lock = threading.RLock()

    def rows(self, sql: str, values=()) -> list[dict]:
        with self.lock:
            return [dict(r) for r in self.db.execute(sql, values)]

    def add_events(self, events: list[dict]) -> None:
        with self.lock, self.db:
            self.db.executemany(f"INSERT INTO events ({','.join(FIELDS)}) VALUES ({','.join('?' * len(FIELDS))})",
                                [[e[f] for f in FIELDS] for e in sorted(events, key=lambda e: e["ts"])])

    def events(self) -> list[dict]:
        return self.rows("SELECT * FROM events ORDER BY ts, id")

    def search(self, text: str, limit: int = 200) -> dict:
        where, values = compile_query(text)
        total = self.rows(f"SELECT COUNT(*) AS n FROM events WHERE {where}", values)[0]["n"]
        return {"total": total, "events": self.rows(f"SELECT * FROM events WHERE {where} ORDER BY ts DESC LIMIT ?", [*values, limit])}

    def save_incidents(self, incidents: list[dict]) -> None:
        with self.lock, self.db:
            self.db.execute("DELETE FROM alerts")
            self.db.execute("DELETE FROM incidents")
            for item in incidents:
                key = self.db.execute("INSERT INTO incidents (title, severity, first, last, score, factors, features, entities) VALUES (?,?,?,?,?,?,?,?)",
                                      (item["title"], item["severity"], item["first"], item["last"], item["score"], json.dumps(item["factors"]),
                                       json.dumps(item["features"]), json.dumps(item["entities"]))).lastrowid
                for a in item["alerts"]:
                    self.db.execute("INSERT INTO alerts (incident, rule, title, severity, technique, tactic, first, last, entities, event_ids, reason) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                                    (key, a["rule"], a["title"], a["severity"], a["technique"], a["tactic"], a["first"], a["last"],
                                     json.dumps(a["entities"]), json.dumps(a["event_ids"]), a["reason"]))
