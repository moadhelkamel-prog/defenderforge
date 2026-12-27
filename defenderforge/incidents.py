"""Incident grouping, deduplication and suppression of detections.

* **Grouping**: detections sharing a user *or* an IP whose timestamps
  are within a configurable window are unioned into one incident
  (transitively, so a chain A-B-C can span more than one window).
  Incident severity is the maximum member severity; each incident
  carries a chronological timeline.
* **Deduplication**: identical ``rule_id + user + ip`` detections
  inside a suppression window collapse to the first occurrence.
* **Suppression rules**: JSON list of ``{rule_id, user, ip, reason}``
  patterns (``fnmatch`` globs, case-insensitive; empty = wildcard)
  for known-benign activity. Suppressed detections are reported,
  never silently dropped.
"""
from __future__ import annotations

import fnmatch
import json
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Iterable, Optional, Union

from .models import Detection

SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}
DEFAULT_WINDOW_MINUTES = 60
DEFAULT_DEDUP_WINDOW_MINUTES = 60


def max_severity(detections: Iterable[Detection]) -> str:
    best = "low"
    for d in detections:
        if SEVERITY_RANK.get(d.severity, 0) > SEVERITY_RANK[best]:
            best = d.severity
    return best


@dataclass
class Incident:
    id: str
    detections: list[Detection] = field(default_factory=list)

    @property
    def severity(self) -> str:
        return max_severity(self.detections)

    @property
    def title(self) -> str:
        rules = self.rule_ids
        subject = self.users[0] if self.users else (self.ips[0] if self.ips else "unknown")
        return f"{subject}: {', '.join(rules)}" if rules else f"{subject}: incident"

    @property
    def users(self) -> list[str]:
        return sorted({d.user for d in self.detections if d.user})

    @property
    def ips(self) -> list[str]:
        return sorted({d.ip for d in self.detections if d.ip})

    @property
    def rule_ids(self) -> list[str]:
        return sorted({d.rule_id for d in self.detections})

    @property
    def first_seen(self) -> Optional[datetime]:
        stamps = [d.timestamp for d in self.detections if d.timestamp]
        return min(stamps) if stamps else None

    @property
    def last_seen(self) -> Optional[datetime]:
        stamps = [d.timestamp for d in self.detections if d.timestamp]
        return max(stamps) if stamps else None

    @property
    def timeline(self) -> list[dict]:
        ordered = sorted(self.detections,
                           key=lambda d: (d.timestamp is None, d.timestamp, d.rule_id))
        return [{
            "timestamp": d.timestamp.isoformat() if d.timestamp else None,
            "rule_id": d.rule_id, "severity": d.severity,
            "user": d.user, "ip": d.ip, "title": d.title,
            "mitre_technique_id": d.mitre_technique_id,
        } for d in ordered]

    def to_dict(self) -> dict:
        return {
            "id": self.id, "title": self.title, "severity": self.severity,
            "users": self.users, "ips": self.ips, "rule_ids": self.rule_ids,
            "detection_count": len(self.detections),
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            "timeline": self.timeline,
            "detections": [d.to_dict() for d in self.detections],
        }


def group_incidents(detections: Iterable[Detection],
                    window_minutes: int = DEFAULT_WINDOW_MINUTES) -> list[Incident]:
    """Group detections sharing user/IP within ``window_minutes``."""
    dets = sorted(detections, key=lambda d: (d.timestamp is None, d.timestamp, d.rule_id))
    parent = list(range(len(dets)))

    def find(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    def union(i, j):
        ri, rj = find(i), find(j)
        if ri != rj:
            parent[max(ri, rj)] = min(ri, rj)

    window = timedelta(minutes=window_minutes)
    for i, a in enumerate(dets):
        for j in range(i + 1, len(dets)):
            b = dets[j]
            if a.timestamp and b.timestamp and b.timestamp - a.timestamp > window:
                break  # sorted by time: later detections only get further away
            if (a.user and a.user == b.user) or (a.ip and a.ip == b.ip):
                union(i, j)
    groups: dict[int, list[Detection]] = {}
    for i, d in enumerate(dets):
        groups.setdefault(find(i), []).append(d)
    incidents = [Incident(id="", detections=members) for members in groups.values()]
    incidents.sort(key=lambda inc: (inc.first_seen is None, inc.first_seen,
                                    -SEVERITY_RANK.get(inc.severity, 0)))
    for n, incident in enumerate(incidents, start=1):
        incident.id = f"INC-{n:04d}"
    return incidents


def deduplicate(detections: Iterable[Detection],
                window_minutes: int = DEFAULT_DEDUP_WINDOW_MINUTES
                ) -> tuple[list[Detection], list[Detection]]:
    """Collapse identical rule+user+ip repeats inside the window.

    Returns ``(kept, dropped)``. A repeat is dropped when it occurs
    within ``window_minutes`` of the last *kept* occurrence; detections
    without timestamps dedup against any kept identical detection.
    """
    ordered = sorted(detections, key=lambda d: (d.timestamp is None, d.timestamp, d.rule_id))
    kept: list[Detection] = []
    dropped: list[Detection] = []
    last_kept: dict[tuple, Optional[datetime]] = {}
    window = timedelta(minutes=window_minutes)
    for d in ordered:
        key = (d.rule_id, d.user, d.ip)
        previous = last_kept.get(key, None)
        if key in last_kept and (previous is None or d.timestamp is None
                                 or d.timestamp - previous <= window):
            dropped.append(d)
        else:
            kept.append(d)
            last_kept[key] = d.timestamp
    return kept, dropped


@dataclass(frozen=True)
class SuppressionRule:
    rule_id: str = "*"
    user: str = "*"
    ip: str = "*"
    reason: str = ""

    def matches(self, detection: Detection) -> bool:
        return (
            fnmatch.fnmatchcase(detection.rule_id.lower(), (self.rule_id or "*").lower())
            and fnmatch.fnmatchcase((detection.user or "").lower(), (self.user or "*").lower())
            and fnmatch.fnmatchcase((detection.ip or "").lower(), (self.ip or "*").lower())
        )

    def to_dict(self) -> dict:
        return {"rule_id": self.rule_id, "user": self.user,
                "ip": self.ip, "reason": self.reason}


def parse_suppressions(data) -> list[SuppressionRule]:
    if isinstance(data, dict):
        data = data.get("suppressions")
    if not isinstance(data, list):
        raise ValueError("suppressions must be a JSON list or {\"suppressions\": [...]}")
    rules = []
    for record in data:
        if not isinstance(record, dict):
            raise ValueError("each suppression rule must be an object")
        rules.append(SuppressionRule(
            rule_id=str(record.get("rule_id") or "*"),
            user=str(record.get("user") or record.get("user_pattern") or "*"),
            ip=str(record.get("ip") or record.get("ip_pattern") or "*"),
            reason=str(record.get("reason") or ""),
        ))
    return rules


def load_suppressions(path: Union[str, Path]) -> list[SuppressionRule]:
    return parse_suppressions(json.loads(Path(path).read_text(encoding="utf-8")))


def apply_suppressions(detections: Iterable[Detection],
                       rules: Iterable[SuppressionRule]
                       ) -> tuple[list[Detection], list[dict]]:
    """Return ``(kept, suppressed)``; suppressed entries carry the reason."""
    rules = list(rules)
    kept, suppressed = [], []
    for d in detections:
        hit = next((r for r in rules if r.matches(d)), None)
        if hit is None:
            kept.append(d)
        else:
            suppressed.append({"detection": d.to_dict(), "reason": hit.reason,
                               "suppression": hit.to_dict()})
    return kept, suppressed


def build_incidents(detections: Iterable[Detection],
                    window_minutes: int = DEFAULT_WINDOW_MINUTES,
                    dedup_window_minutes: Optional[int] = DEFAULT_DEDUP_WINDOW_MINUTES,
                    suppressions: Iterable[SuppressionRule] = ()
                    ) -> tuple[list[Incident], dict]:
    """Full pipeline: suppress -> dedup -> group. Returns (incidents, stats)."""
    dets = list(detections)
    kept, suppressed = apply_suppressions(dets, suppressions)
    dropped: list[Detection] = []
    if dedup_window_minutes is not None:
        kept, dropped = deduplicate(kept, dedup_window_minutes)
    incidents = group_incidents(kept, window_minutes)
    stats = {
        "input_detections": len(dets),
        "suppressed": len(suppressed),
        "deduplicated": len(dropped),
        "grouped_detections": len(kept),
        "incidents": len(incidents),
        "suppressed_detail": suppressed,
    }
    return incidents, stats
