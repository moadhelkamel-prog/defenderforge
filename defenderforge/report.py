"""JSON / CSV export of detections (and a small text summary)."""
from __future__ import annotations

import csv
import io
import json
from collections import Counter
from pathlib import Path
from typing import Iterable, Union

from .models import Detection

CSV_FIELDS = [
    "rule_id", "title", "severity", "mitre_tactic", "mitre_technique_id",
    "mitre_technique_name", "user", "ip", "timestamp", "description", "evidence",
]


def detections_to_json(detections: Iterable[Detection], indent: int = 2) -> str:
    return json.dumps([d.to_dict() for d in detections], indent=indent, ensure_ascii=False)


def detections_to_csv(detections: Iterable[Detection]) -> str:
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=CSV_FIELDS)
    writer.writeheader()
    for d in detections:
        row = d.to_dict()
        row["evidence"] = json.dumps(row["evidence"], ensure_ascii=False)
        writer.writerow({k: row.get(k, "") for k in CSV_FIELDS})
    return buf.getvalue()


def write_report(detections, path: Union[str, Path], fmt: str = "") -> Path:
    """Write detections to ``path``; format inferred from suffix if omitted."""
    path = Path(path)
    fmt = (fmt or path.suffix.lstrip(".")).lower()
    if fmt == "csv":
        path.write_text(detections_to_csv(detections), encoding="utf-8")
    elif fmt == "json":
        path.write_text(detections_to_json(detections), encoding="utf-8")
    else:
        raise ValueError(f"unsupported report format: {fmt!r} (use json or csv)")
    return path


def summarise(detections: list[Detection], total_events: int = 0) -> str:
    """Human-readable console summary."""
    by_rule = Counter(d.rule_id for d in detections)
    by_severity = Counter(d.severity for d in detections)
    lines = []
    if total_events:
        lines.append(f"Events analysed : {total_events}")
    lines.append(f"Detections      : {len(detections)}")
    if by_severity:
        lines.append("By severity     : " + ", ".join(
            f"{s}={by_severity[s]}" for s in ("critical", "high", "medium", "low")
            if by_severity.get(s)))
    for rule_id in sorted(by_rule):
        lines.append(f"  {rule_id:<28} {by_rule[rule_id]}")
    return "\n".join(lines)
