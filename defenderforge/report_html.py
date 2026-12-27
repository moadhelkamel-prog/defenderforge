"""Standalone HTML incident report (inline CSS, print stylesheet).

No external assets, no JavaScript, no CDN: the file can be emailed,
archived or printed as-is. All values are HTML-escaped. Synthetic /
assumption labelling is part of the report, not an afterthought.
"""
from __future__ import annotations

import html
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Optional, Union

from .incidents import Incident, group_incidents
from .models import Detection

SEVERITY_COLORS = {"critical": "#b42318", "high": "#dc6803",
                   "medium": "#b54708", "low": "#175cd3"}

_CSS = """
body{font-family:system-ui,-apple-system,'Segoe UI',sans-serif;color:#101828;
 margin:0;background:#f9fafb}
main{max-width:1080px;margin:0 auto;padding:32px 24px 48px}
h1{margin:0 0 4px;font-size:28px}h2{margin:32px 0 10px;font-size:20px}
h3{margin:20px 0 8px;font-size:16px}.sub,.muted{color:#475467}
.banner{border:1px solid #fdb022;background:#fffaeb;border-radius:8px;
 padding:12px 16px;margin:16px 0}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));
 gap:12px;margin:16px 0}
.card{background:#fff;border:1px solid #eaecf0;border-radius:10px;padding:16px}
.card .n{font-size:30px;font-weight:700}.card .l{color:#475467;font-size:13px}
table{width:100%;border-collapse:collapse;background:#fff;font-size:13px;
 border:1px solid #eaecf0}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid #eaecf0;
 vertical-align:top}
th{background:#f2f4f7;color:#344054}.sev{font-weight:700;text-transform:uppercase}
.incident{background:#fff;border:1px solid #eaecf0;border-radius:10px;
 padding:16px;margin:12px 0}
footer{color:#475467;font-size:12px;margin-top:40px}
@media print{
 body{background:#fff}main{max-width:none;padding:0}
 .card,.incident,table{border-color:#999;break-inside:avoid}
 h2{break-after:avoid}thead{display:table-header-group}
 a{color:inherit;text-decoration:none}
 @page{margin:18mm 14mm}
}
"""

ASSUMPTIONS = [
    "Bundled demo data is synthetic: invented users (@contoso.example) and "
    "RFC 5737 documentation IPs. It is not telemetry from any real tenant.",
    "Detections are lab heuristics over Entra ID sign-in fields; thresholds "
    "are configurable defaults, not Microsoft product verdicts.",
    "Incidents group detections sharing a user or IP within the grouping "
    "window; grouping is a triage aid, not proof of a single attacker.",
    "Timestamps are shown in UTC as recorded in the source events.",
]


def esc(value) -> str:
    return html.escape(str(value if value is not None else ""), quote=True)


def _fmt_ts(value: Optional[datetime]) -> str:
    return value.strftime("%Y-%m-%d %H:%M UTC") if value else "—"


def _breakdown_table(title: str, counter: Counter, key_header: str) -> str:
    rows = "".join(f"<tr><td>{esc(k)}</td><td>{v}</td></tr>"
                   for k, v in sorted(counter.items(), key=lambda kv: (-kv[1], kv[0])))
    rows = rows or '<tr><td colspan="2">No data</td></tr>'
    return (f"<h3>{esc(title)}</h3><table><thead><tr><th>{esc(key_header)}</th>"
            f"<th>Detections</th></tr></thead><tbody>{rows}</tbody></table>")


def render_html_report(stats: dict, detections: Iterable[Detection],
                       incidents: Optional[Iterable[Incident]] = None,
                       title: str = "DefenderForge Incident Report",
                       generated_at: Optional[datetime] = None) -> str:
    detections = list(detections)
    if incidents is None:
        incidents = group_incidents(detections)
    incidents = list(incidents)
    generated = generated_at or datetime.now(timezone.utc)
    by_severity = Counter(d.severity for d in detections)
    by_technique = Counter(f"{d.mitre_technique_id} {d.mitre_technique_name}"
                           for d in detections)
    by_tactic = Counter(d.mitre_tactic for d in detections)

    incident_blocks = []
    for incident in incidents:
        timeline_rows = "".join(
            "<tr>"
            f"<td>{esc((entry['timestamp'] or '—')[:16].replace('T', ' '))}</td>"
            f'<td class="sev" style="color:{SEVERITY_COLORS.get(entry["severity"], "#101828")}">'
            f"{esc(entry['severity'])}</td>"
            f"<td>{esc(entry['rule_id'])}</td><td>{esc(entry['mitre_technique_id'])}</td>"
            f"<td>{esc(entry['user'] or '—')}</td><td>{esc(entry['ip'] or '—')}</td>"
            f"<td>{esc(entry['title'])}</td></tr>"
            for entry in incident.timeline)
        incident_blocks.append(
            f'<section class="incident"><h3>{esc(incident.id)} — {esc(incident.title)} '
            f'(<span class="sev" style="color:{SEVERITY_COLORS.get(incident.severity, "#101828")}">'
            f"{esc(incident.severity)}</span>)</h3>"
            f'<p class="muted">{len(incident.detections)} detection(s) · '
            f"users: {esc(', '.join(incident.users) or '—')} · "
            f"IPs: {esc(', '.join(incident.ips) or '—')} · "
            f"{esc(_fmt_ts(incident.first_seen))} → {esc(_fmt_ts(incident.last_seen))}</p>"
            "<table><thead><tr><th>Time (UTC)</th><th>Severity</th><th>Rule</th>"
            "<th>MITRE</th><th>User</th><th>IP</th><th>Title</th></tr></thead>"
            f"<tbody>{timeline_rows}</tbody></table></section>")
    if not incident_blocks:
        incident_blocks = ['<p class="muted">No incidents (no detections).</p>']

    det_rows = "".join(
        "<tr>"
        f'<td class="sev" style="color:{SEVERITY_COLORS.get(d.severity, "#101828")}">{esc(d.severity)}</td>'
        f"<td>{esc(d.rule_id)}</td><td>{esc(d.mitre_technique_id)}</td>"
        f"<td>{esc(d.user or '—')}</td><td>{esc(d.ip or '—')}</td>"
        f"<td>{esc(_fmt_ts(d.timestamp))}</td><td>{esc(d.description)}</td></tr>"
        for d in detections) or '<tr><td colspan="7">No detections</td></tr>'
    assumptions = "".join(f"<li>{esc(item)}</li>" for item in ASSUMPTIONS)

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{esc(title)}</title><style>{_CSS}</style></head>
<body><main>
<h1>{esc(title)}</h1>
<p class="sub">Entra ID sign-in detections mapped to MITRE ATT&amp;CK ·
generated {esc(_fmt_ts(generated))}</p>
<div class="banner"><strong>Synthetic data notice:</strong> the bundled
DefenderForge demo dataset is invented (@contoso.example users, RFC 5737
IPs). Treat figures below as lab output, not real tenant telemetry,
unless this report was generated from your own export.</div>

<h2>Summary</h2>
<section class="cards">
<div class="card"><div class="n">{stats.get('total_events', 0)}</div><div class="l">Sign-in events</div></div>
<div class="card"><div class="n">{len(detections)}</div><div class="l">Detections</div></div>
<div class="card"><div class="n">{len(incidents)}</div><div class="l">Incidents</div></div>
<div class="card"><div class="n">{by_severity.get('critical', 0) + by_severity.get('high', 0)}</div><div class="l">Critical + high</div></div>
</section>
{_breakdown_table('Detections by severity', by_severity, 'Severity')}
{_breakdown_table('MITRE ATT&CK techniques', by_technique, 'Technique')}
{_breakdown_table('MITRE ATT&CK tactics', by_tactic, 'Tactic')}

<h2>Incidents and timelines</h2>
{''.join(incident_blocks)}

<h2>All detections</h2>
<table><thead><tr><th>Severity</th><th>Rule</th><th>MITRE</th><th>User</th>
<th>IP</th><th>Time (UTC)</th><th>Description</th></tr></thead>
<tbody>{det_rows}</tbody></table>

<h2>Assumptions and limitations</h2>
<ul>{assumptions}</ul>
<footer>DefenderForge — stdlib-only security lab. This report is a single
standalone HTML file (inline CSS, print stylesheet, no external assets).</footer>
</main></body></html>
"""


def report_from_db(db, title: str = "DefenderForge Incident Report") -> str:
    detections = db.query_detections()
    return render_html_report(db.stats(), detections,
                              group_incidents(detections), title=title)


def write_html_report(db, path: Union[str, Path]) -> Path:
    path = Path(path)
    if path.parent and str(path.parent) not in ("", "."):
        path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(report_from_db(db), encoding="utf-8")
    return path
