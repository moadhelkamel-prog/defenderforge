"""SQLite storage for sign-in events and detections (stdlib sqlite3)."""
from __future__ import annotations

import json
import sqlite3
from collections import Counter
from pathlib import Path
from typing import Iterable, Optional, Union

from .models import Detection, SignInEvent
from .parser import parse_event, parse_timestamp

_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id TEXT PRIMARY KEY,
    timestamp TEXT, user_principal_name TEXT, user_display_name TEXT,
    ip_address TEXT, city TEXT, country TEXT,
    latitude REAL, longitude REAL, error_code INTEGER,
    client_app TEXT, risk_level TEXT, risk_state TEXT,
    session_id TEXT, app_display_name TEXT, raw_json TEXT
);
CREATE TABLE IF NOT EXISTS detections (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_id TEXT, title TEXT, severity TEXT,
    mitre_tactic TEXT, mitre_technique_id TEXT, mitre_technique_name TEXT,
    user TEXT, ip TEXT, timestamp TEXT, evidence_json TEXT, description TEXT
);
CREATE INDEX IF NOT EXISTS idx_events_user ON events(user_principal_name);
CREATE INDEX IF NOT EXISTS idx_detections_rule ON detections(rule_id);
CREATE INDEX IF NOT EXISTS idx_detections_severity ON detections(severity);
"""


class DefenderDB:
    """Thin SQLite wrapper. ``path=":memory:"`` for ephemeral/demo use."""

    def __init__(self, path: Union[str, Path] = ":memory:"):
        self.path = str(path)
        self.conn = sqlite3.connect(self.path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(_SCHEMA)
        self.conn.commit()

    # -- writes ----------------------------------------------------------
    def insert_events(self, events: Iterable[SignInEvent]) -> int:
        rows = [(
            e.id or f"{e.user}-{e.created_at}", e.created_at.isoformat() if e.created_at else None,
            e.user_principal_name, e.user_display_name, e.ip_address, e.city, e.country,
            e.latitude, e.longitude, e.error_code, e.client_app, e.risk_level,
            e.risk_state, e.session_id, e.app_display_name, json.dumps(e.raw),
        ) for e in events]
        self.conn.executemany(
            "INSERT OR REPLACE INTO events VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", rows)
        self.conn.commit()
        return len(rows)

    def insert_detections(self, detections: Iterable[Detection]) -> int:
        rows = [(
            d.rule_id, d.title, d.severity, d.mitre_tactic, d.mitre_technique_id,
            d.mitre_technique_name, d.user, d.ip,
            d.timestamp.isoformat() if d.timestamp else None,
            json.dumps(d.evidence), d.description,
        ) for d in detections]
        self.conn.executemany(
            "INSERT INTO detections (rule_id,title,severity,mitre_tactic,"
            "mitre_technique_id,mitre_technique_name,user,ip,timestamp,"
            "evidence_json,description) VALUES (?,?,?,?,?,?,?,?,?,?,?)", rows)
        self.conn.commit()
        return len(rows)

    def clear(self) -> None:
        self.conn.executescript("DELETE FROM events; DELETE FROM detections;")
        self.conn.commit()

    # -- reads -----------------------------------------------------------
    def query_events(self, user: Optional[str] = None, limit: int = 10000) -> list[SignInEvent]:
        sql, params = "SELECT raw_json FROM events", []
        if user:
            sql += " WHERE user_principal_name = ?"
            params.append(user)
        sql += " ORDER BY timestamp LIMIT ?"
        params.append(limit)
        return [parse_event(json.loads(r["raw_json"]))
                for r in self.conn.execute(sql, params)]

    def query_detections(self, severity: Optional[str] = None,
                         rule_id: Optional[str] = None,
                         limit: int = 10000) -> list[Detection]:
        sql, params, clauses = "SELECT * FROM detections", [], []
        if severity:
            clauses.append("severity = ?"); params.append(severity)
        if rule_id:
            clauses.append("rule_id = ?"); params.append(rule_id)
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY timestamp, rule_id LIMIT ?"
        params.append(limit)
        return [Detection(
            rule_id=r["rule_id"], title=r["title"], severity=r["severity"],
            mitre_tactic=r["mitre_tactic"], mitre_technique_id=r["mitre_technique_id"],
            mitre_technique_name=r["mitre_technique_name"], user=r["user"] or "",
            ip=r["ip"] or "", timestamp=parse_timestamp(r["timestamp"]),
            evidence=json.loads(r["evidence_json"] or "{}"),
            description=r["description"] or "",
        ) for r in self.conn.execute(sql, params)]

    def stats(self) -> dict:
        def counts(sql):
            return {r[0] or "unknown": r[1] for r in self.conn.execute(sql)}

        total_events = self.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        total_detections = self.conn.execute("SELECT COUNT(*) FROM detections").fetchone()[0]
        successes = self.conn.execute(
            "SELECT COUNT(*) FROM events WHERE error_code = 0").fetchone()[0]
        timeline = Counter()
        for (ts,) in self.conn.execute(
                "SELECT timestamp FROM detections WHERE timestamp IS NOT NULL"):
            timeline[ts[:13] + ":00"] += 1  # YYYY-MM-DDTHH:00 bucket
        return {
            "total_events": total_events,
            "total_detections": total_detections,
            "successful_signins": successes,
            "failed_signins": total_events - successes,
            "by_severity": counts(
                "SELECT severity, COUNT(*) FROM detections GROUP BY severity"),
            "by_rule": counts(
                "SELECT rule_id, COUNT(*) FROM detections GROUP BY rule_id"),
            "by_tactic": counts(
                "SELECT mitre_tactic, COUNT(*) FROM detections GROUP BY mitre_tactic"),
            "top_users": [{"user": r[0], "detections": r[1]} for r in self.conn.execute(
                "SELECT user, COUNT(*) c FROM detections WHERE user != '' "
                "GROUP BY user ORDER BY c DESC, user LIMIT 10")],
            "top_ips": [{"ip": r[0], "detections": r[1]} for r in self.conn.execute(
                "SELECT ip, COUNT(*) c FROM detections WHERE ip != '' "
                "GROUP BY ip ORDER BY c DESC, ip LIMIT 10")],
            "timeline_by_hour": [{"hour": h, "detections": timeline[h]}
                                 for h in sorted(timeline)],
        }

    def close(self) -> None:
        self.conn.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
