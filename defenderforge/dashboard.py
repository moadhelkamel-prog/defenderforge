"""Stdlib-only dashboard: dark UI, inline SVG charts, JSON API.

No CDN, no JavaScript framework, no external assets — everything is
rendered server-side with ``http.server`` so the lab runs anywhere
Python does. All user-derived values are HTML-escaped.
"""
from __future__ import annotations

import hmac
import html
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Optional
from urllib.parse import parse_qs, urlparse

from .api_spec import ENDPOINTS, openapi_document
from .cost import estimate_monthly_cost
from .coverage import load_coverage
from .db import DefenderDB
from .incidents import group_incidents
from .models import Detection

SEVERITY_COLORS = {"critical": "#f85149", "high": "#fb8500",
                   "medium": "#e3b341", "low": "#58a6ff"}
BAR_COLOR = "#2dd4bf"
SYNTHETIC_FOOTER = "Synthetic demo data — invented users (@contoso.example) and RFC 5737 IPs. Not real tenant telemetry."

# FR/EN UI labels (?lang=fr|en, default en). Detection titles/descriptions
# stay as produced by the rules; only dashboard chrome is translated.
TRANSLATIONS = {
    "en": {
        "subtitle": "Entra ID sign-in detections · MITRE ATT&CK mapped",
        "events": "Sign-in events", "detections": "Detections",
        "successful": "Successful sign-ins", "failed": "Failed sign-ins",
        "by_severity": "Detections by severity",
        "tactic_counts": "MITRE tactic counts",
        "timeline": "Timeline by hour (UTC)",
        "top_users": "Top users", "top_ips": "Top IPs",
        "user": "User", "ip": "IP", "severity": "Severity", "rule": "Rule",
        "time": "Time (UTC)", "description": "Description",
        "incidents": "Incidents", "incident": "Incident",
        "rules": "Rules", "first_seen": "First seen", "last_seen": "Last seen",
        "no_data": "No data", "no_detections": "No detections",
        "mutation": "Mutation resilience % (synthetic lab)",
        "api_docs": "API documentation", "endpoint": "Endpoint",
        "summary": "Summary", "footer": SYNTHETIC_FOOTER,
    },
    "fr": {
        "subtitle": "Détections de connexion Entra ID · cartographiées MITRE ATT&CK",
        "events": "Événements de connexion", "detections": "Détections",
        "successful": "Connexions réussies", "failed": "Connexions échouées",
        "by_severity": "Détections par gravité",
        "tactic_counts": "Nombre par tactique MITRE",
        "timeline": "Chronologie par heure (UTC)",
        "top_users": "Utilisateurs les plus touchés", "top_ips": "IP les plus fréquentes",
        "user": "Utilisateur", "ip": "IP", "severity": "Gravité", "rule": "Règle",
        "time": "Heure (UTC)", "description": "Description",
        "incidents": "Incidents", "incident": "Incident",
        "rules": "Règles", "first_seen": "Première occurrence",
        "last_seen": "Dernière occurrence",
        "no_data": "Aucune donnée", "no_detections": "Aucune détection",
        "mutation": "Résilience aux mutations % (labo synthétique)",
        "api_docs": "Documentation de l'API", "endpoint": "Point de terminaison",
        "summary": "Résumé",
        "footer": "Données de démonstration synthétiques — utilisateurs inventés "
                  "(@contoso.example) et IP RFC 5737. Pas de télémétrie réelle.",
    },
}


def normalise_lang(lang) -> str:
    return lang if lang in TRANSLATIONS else "en"


def render_api_docs(lang: str = "en") -> str:
    """Endpoint list page (no CDN); mirrors docs/openapi.json."""
    t = TRANSLATIONS[normalise_lang(lang)]
    rows = "".join(
        f"<tr><td>{esc(method)}</td><td><code>{esc(path)}</code></td>"
        f"<td>{esc(summary)}</td>"
        f"<td>{esc(', '.join(name for name, _ in params) or '—')}</td></tr>"
        for method, path, summary, params in ENDPOINTS)
    return f"""<!DOCTYPE html>
<html lang="{normalise_lang(lang)}"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>DefenderForge — {esc(t['api_docs'])}</title><style>{_CSS}</style></head>
<body><header><h1>DefenderForge — {esc(t['api_docs'])}</h1>
<div class="sub">OpenAPI 3.0: <a href="/api/openapi.json">/api/openapi.json</a>
(docs/openapi.json in the repo) · <a href="/?lang=en">EN</a> · <a href="/?lang=fr">FR</a></div></header>
<main><section class="panel"><table>
<tr><th>Method</th><th>{esc(t['endpoint'])}</th><th>{esc(t['summary'])}</th><th>Query</th></tr>
{rows}</table></section></main>
<footer>{esc(t['footer'])}</footer></body></html>"""


def esc(value) -> str:
    return html.escape(str(value if value is not None else ""), quote=True)


def _bar_chart_svg(title: str, items: list[tuple[str, int]], colors=None,
                   width: int = 520) -> str:
    """Horizontal bar chart as inline SVG."""
    if not items:
        body = '<text x="10" y="34" fill="#8b949e" font-size="13">No data</text>'
        height = 52
    else:
        max_v = max(v for _, v in items) or 1
        row_h, label_w = 26, 190
        height = 34 + row_h * len(items)
        parts = []
        for i, (label, value) in enumerate(items):
            y = 30 + i * row_h
            bar_w = max(2, int((width - label_w - 60) * value / max_v))
            color = (colors or {}).get(label, BAR_COLOR)
            parts.append(
                f'<text x="10" y="{y + 14}" fill="#e6edf3" font-size="12">{esc(label)}</text>'
                f'<rect x="{label_w}" y="{y}" width="{bar_w}" height="16" rx="3" fill="{color}"/>'
                f'<text x="{label_w + bar_w + 8}" y="{y + 13}" fill="#e6edf3" font-size="12">{value}</text>'
            )
        body = "".join(parts)
    return (f'<svg viewBox="0 0 {width} {height}" width="{width}" height="{height}" role="img" '
            f'aria-label="{esc(title)}">'
            f'<text x="10" y="18" fill="#e6edf3" font-size="14" font-weight="bold">{esc(title)}</text>'
            f"{body}</svg>")


def render_overview_svg(stats: dict, width: int = 1080, height: int = 440) -> str:
    """Standalone SVG summary (used for docs/screenshots previews)."""
    sev = [(s, stats.get("by_severity", {}).get(s, 0))
           for s in ("critical", "high", "medium", "low")]
    rules = sorted(stats.get("by_rule", {}).items())
    chart1 = _bar_chart_svg("Detections by severity", sev, SEVERITY_COLORS, width=500)
    chart2 = _bar_chart_svg("Detections by rule", rules, width=500)
    return f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" width="{width}" height="{height}">
<rect width="100%" height="100%" fill="#0d1117"/>
<text x="32" y="48" fill="#e6edf3" font-size="28" font-weight="bold">DefenderForge — Overview</text>
<text x="32" y="78" fill="#8b949e" font-size="15">{stats.get("total_events", 0)} sign-in events analysed · {stats.get("total_detections", 0)} detections · {stats.get("successful_signins", 0)} successful / {stats.get("failed_signins", 0)} failed</text>
<g transform="translate(32,110)">{chart1}</g>
<g transform="translate(556,110)">{chart2}</g>
<text x="32" y="{height - 24}" fill="#8b949e" font-size="12">{esc(SYNTHETIC_FOOTER)}</text>
</svg>
'''


def render_detections_svg(detections: list[Detection], width: int = 1080) -> str:
    """Standalone SVG table of detections (docs/screenshots preview)."""
    rows = detections[:14]
    height = 150 + 30 * max(1, len(rows)) + 50
    parts = []
    for i, d in enumerate(rows):
        y = 140 + i * 30
        color = SEVERITY_COLORS.get(d.severity, BAR_COLOR)
        ts = d.timestamp.strftime("%Y-%m-%d %H:%M") if d.timestamp else ""
        parts.append(
            f'<rect x="32" y="{y - 16}" width="10" height="10" rx="2" fill="{color}"/>'
            f'<text x="52" y="{y}" fill="#e6edf3" font-size="13">{esc(d.severity.upper())}</text>'
            f'<text x="140" y="{y}" fill="#e6edf3" font-size="13">{esc(d.rule_id)}</text>'
            f'<text x="360" y="{y}" fill="#8b949e" font-size="13">{esc(d.mitre_technique_id)}</text>'
            f'<text x="470" y="{y}" fill="#e6edf3" font-size="13">{esc(d.user or "—")}</text>'
            f'<text x="760" y="{y}" fill="#8b949e" font-size="13">{esc(d.ip)}</text>'
            f'<text x="900" y="{y}" fill="#8b949e" font-size="13">{esc(ts)}</text>'
        )
    return f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" width="{width}" height="{height}">
<rect width="100%" height="100%" fill="#0d1117"/>
<text x="32" y="48" fill="#e6edf3" font-size="28" font-weight="bold">DefenderForge — Detections</text>
<text x="32" y="78" fill="#8b949e" font-size="15">{len(detections)} detections mapped to MITRE ATT&amp;CK</text>
<text x="52" y="112" fill="#8b949e" font-size="12">SEVERITY</text>
<text x="140" y="112" fill="#8b949e" font-size="12">RULE</text>
<text x="360" y="112" fill="#8b949e" font-size="12">MITRE</text>
<text x="470" y="112" fill="#8b949e" font-size="12">USER</text>
<text x="760" y="112" fill="#8b949e" font-size="12">IP</text>
<text x="900" y="112" fill="#8b949e" font-size="12">TIME (UTC)</text>
{''.join(parts)}
<text x="32" y="{height - 24}" fill="#8b949e" font-size="12">{esc(SYNTHETIC_FOOTER)}</text>
</svg>
'''


_CSS = """
body{background:#0d1117;color:#e6edf3;font-family:system-ui,-apple-system,'Segoe UI',sans-serif;margin:0}
header{padding:24px 32px 8px}h1{margin:0;font-size:26px}.sub{color:#8b949e;margin-top:6px}
main{padding:16px 32px 32px;display:grid;gap:16px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px}
.card,.panel{background:#161b22;border:1px solid #30363d;border-radius:10px;padding:16px}
.card .n{font-size:30px;font-weight:700}.card .l{color:#8b949e;font-size:13px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(340px,1fr));gap:16px}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{text-align:left;padding:7px 8px;border-bottom:1px solid #21262d;vertical-align:top}
th{color:#8b949e;font-weight:600}.sev{font-weight:700;text-transform:uppercase;font-size:11px}
footer{color:#8b949e;font-size:12px;padding:0 32px 24px}
"""


def _cost_coverage_html(stats: dict) -> tuple[str, str]:
    """Sentinel cost-estimate + MITRE coverage cards (both clearly labelled)."""
    events = stats.get("total_events", 0) or 0
    est = estimate_monthly_cost(events_per_day=events)
    try:
        report = load_coverage()
        covered = [e for e in report.per_tactic if e.detection_count]
        tactic_rows = "".join(
            f"<tr><td>{esc(e.tactic_id)} {esc(e.tactic)}</td>"
            f"<td>{e.detection_count}</td><td>{esc(', '.join(e.techniques))}</td></tr>"
            for e in covered)
        coverage_card = (
            f'<div class="card"><div class="n">{esc(report.score)}</div>'
            f'<div class="l">MITRE ATT&amp;CK tactic coverage '
            f'({report.spec_detections} specs + {report.curated_detections} curated KQL; '
            f'breadth indicator, not production coverage)</div></div>')
        coverage_panel = (
            '<div class="panel"><h3>MITRE coverage by tactic</h3>'
            '<table><tr><th>Tactic</th><th>Detections</th><th>Techniques</th></tr>'
            f'{tactic_rows}</table></div>')
    except Exception:  # dashboard must still render without the repo tree
        coverage_card = coverage_panel = ""
    cost_card = (
        f'<div class="card"><div class="n">${est.total_monthly:,.2f}/mo</div>'
        f'<div class="l">Sentinel cost ESTIMATE at demo volume '
        f'({events:,} events/day assumed, {est.avg_event_kb:g} KB/event, '
        f'{est.gb_per_day:.3f} GB/day, ${est.price_per_gb:.2f}/GB combined '
        f'Log Analytics + Sentinel assumption — not a quote)</div></div>')
    return cost_card + coverage_card, coverage_panel


_MUTATION_CACHE: dict = {}


def _mutation_panel_html(lang: str = "en") -> str:
    """Mutation-resilience summary from a cached default-seed run.

    Synthetic lab measurement (docs/mutation-testing.md), not real-world
    detection efficacy. Cached: the suite is deterministic per seed.
    """
    if "items" not in _MUTATION_CACHE:
        try:
            from .mutation import run_mutation_suite
            report = run_mutation_suite()  # default seed
            res = report["resilience"]
            _MUTATION_CACHE["items"] = [
                (rule, round(agg["score"] * 100))
                for rule, agg in sorted(res["per_detection"].items())]
            _MUTATION_CACHE["overall"] = round(res["overall_score"] * 100)
            _MUTATION_CACHE["cells"] = (res["detected_variant_cells"],
                                        res["total_variant_cells"])
            _MUTATION_CACHE["label"] = report["label"]
        except Exception:  # dashboard must still render if suite breaks
            _MUTATION_CACHE["items"] = []
    items = _MUTATION_CACHE.get("items") or []
    if not items:
        return ""
    detected, total = _MUTATION_CACHE["cells"]
    chart = _bar_chart_svg(TRANSLATIONS[normalise_lang(lang)]["mutation"], items)
    return (f'<div class="panel">{chart}'
            f'<p>Overall {_MUTATION_CACHE["overall"]}% '
            f'({detected}/{total} adversary variants still detected). '
            f'{esc(_MUTATION_CACHE["label"])}</p></div>')


def render_html(stats: dict, detections: list[Detection], lang: str = "en") -> str:
    lang = normalise_lang(lang)
    t = TRANSLATIONS[lang]
    sev_items = [(s, stats.get("by_severity", {}).get(s, 0))
                 for s in ("critical", "high", "medium", "low")]
    tactic_items = sorted(stats.get("by_tactic", {}).items())
    timeline_items = [(x["hour"][5:], x["detections"]) for x in stats.get("timeline_by_hour", [])]
    top_rows = "".join(
        f"<tr><td>{esc(u['user'])}</td><td>{u['detections']}</td></tr>"
        for u in stats.get("top_users", [])) or f'<tr><td colspan="2">{esc(t["no_data"])}</td></tr>'
    ip_rows = "".join(
        f"<tr><td>{esc(u['ip'])}</td><td>{u['detections']}</td></tr>"
        for u in stats.get("top_ips", [])) or f'<tr><td colspan="2">{esc(t["no_data"])}</td></tr>'
    extra_cards, coverage_panel = _cost_coverage_html(stats)
    incidents = group_incidents(detections)
    incident_rows = "".join(
        "<tr>"
        f"<td>{esc(i.id)}</td>"
        f'<td class="sev" style="color:{SEVERITY_COLORS.get(i.severity, BAR_COLOR)}">{esc(i.severity)}</td>'
        f"<td>{esc(', '.join(i.users) or '—')}</td><td>{esc(', '.join(i.ips) or '—')}</td>"
        f"<td>{esc(', '.join(i.rule_ids))}</td><td>{len(i.detections)}</td>"
        f"<td>{esc(i.first_seen.strftime('%Y-%m-%d %H:%M') if i.first_seen else '')}</td>"
        f"<td>{esc(i.last_seen.strftime('%Y-%m-%d %H:%M') if i.last_seen else '')}</td></tr>"
        for i in incidents) or f'<tr><td colspan="8">{esc(t["no_detections"])}</td></tr>'
    det_rows = "".join(
        "<tr>"
        f'<td class="sev" style="color:{SEVERITY_COLORS.get(d.severity, BAR_COLOR)}">{esc(d.severity)}</td>'
        f"<td>{esc(d.rule_id)}<br><small>{esc(d.title)}</small></td>"
        f"<td>{esc(d.mitre_technique_id)}<br><small>{esc(d.mitre_tactic)}</small></td>"
        f"<td>{esc(d.user or '—')}</td><td>{esc(d.ip)}</td>"
        f"<td>{esc(d.timestamp.strftime('%Y-%m-%d %H:%M') if d.timestamp else '')}</td>"
        f"<td>{esc(d.description)}</td></tr>"
        for d in detections) or f'<tr><td colspan="7">{esc(t["no_detections"])}</td></tr>'
    return f"""<!DOCTYPE html>
<html lang="{lang}"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>DefenderForge Dashboard</title><style>{_CSS}</style></head>
<body>
<header><h1>DefenderForge</h1>
<div class="sub">{esc(t['subtitle'])} · API: /api/stats · /api/detections · /api/incidents · <a href="/api/docs?lang={lang}">{esc(t['api_docs'])}</a> · <a href="/?lang=en">EN</a> · <a href="/?lang=fr">FR</a></div></header>
<main>
<section class="cards">
<div class="card"><div class="n">{stats.get('total_events', 0)}</div><div class="l">{esc(t['events'])}</div></div>
<div class="card"><div class="n">{stats.get('total_detections', 0)}</div><div class="l">{esc(t['detections'])}</div></div>
<div class="card"><div class="n">{stats.get('successful_signins', 0)}</div><div class="l">{esc(t['successful'])}</div></div>
<div class="card"><div class="n">{stats.get('failed_signins', 0)}</div><div class="l">{esc(t['failed'])}</div></div>
<div class="card"><div class="n">{len(incidents)}</div><div class="l">{esc(t['incidents'])}</div></div>
{extra_cards}
</section>
<section class="grid">
<div class="panel">{_bar_chart_svg(t['by_severity'], sev_items, SEVERITY_COLORS)}</div>
<div class="panel">{_bar_chart_svg(t['tactic_counts'], tactic_items)}</div>
<div class="panel">{_bar_chart_svg(t['timeline'], timeline_items)}</div>
<div class="panel"><h3>{esc(t['top_users'])}</h3><table><tr><th>{esc(t['user'])}</th><th>{esc(t['detections'])}</th></tr>{top_rows}</table>
<h3>{esc(t['top_ips'])}</h3><table><tr><th>{esc(t['ip'])}</th><th>{esc(t['detections'])}</th></tr>{ip_rows}</table></div>
{coverage_panel}
{_mutation_panel_html(lang)}
</section>
<section class="panel"><h3>{esc(t['incidents'])}</h3>
<table><tr><th>{esc(t['incident'])}</th><th>{esc(t['severity'])}</th><th>{esc(t['user'])}</th><th>{esc(t['ip'])}</th><th>{esc(t['rules'])}</th><th>{esc(t['detections'])}</th><th>{esc(t['first_seen'])}</th><th>{esc(t['last_seen'])}</th></tr>
{incident_rows}</table></section>
<section class="panel"><h3>{esc(t['detections'])}</h3>
<table><tr><th>{esc(t['severity'])}</th><th>{esc(t['rule'])}</th><th>MITRE</th><th>{esc(t['user'])}</th><th>{esc(t['ip'])}</th><th>{esc(t['time'])}</th><th>{esc(t['description'])}</th></tr>
{det_rows}</table></section>
</main>
<footer>{esc(t['footer'])}</footer>
</body></html>"""


AUTH_TOKEN_ENV = "DEFENDERFORGE_DASHBOARD_TOKEN"


def _authorised(headers, query: dict, expected: str) -> bool:
    """Constant-time check of Bearer header or ?token= against expected."""
    auth = headers.get("Authorization", "")
    presented = auth[7:] if auth.startswith("Bearer ") else ""
    if not presented:
        presented = (query.get("token") or [""])[0]
    return bool(presented) and hmac.compare_digest(presented, expected)


def make_handler(db: DefenderDB, auth_token: Optional[str] = None):
    # None -> read env at server creation; "" -> auth explicitly disabled.
    if auth_token is None:
        auth_token = os.environ.get(AUTH_TOKEN_ENV, "")
    class Handler(BaseHTTPRequestHandler):
        server_version = "DefenderForge/1.1"

        def log_message(self, *args):  # keep console quiet
            pass

        def _send(self, code: int, body: bytes, content_type: str):
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):  # noqa: N802 (http.server API)
            parsed = urlparse(self.path)
            query = parse_qs(parsed.query)
            # /health stays open for container healthchecks (no data exposed).
            if auth_token and parsed.path != "/health" and not _authorised(
                    self.headers, query, auth_token):
                body = b'{"error": "unauthorized"}'
                self.send_response(401)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("WWW-Authenticate", "Bearer")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                self.wfile.write(body)
                return
            if parsed.path == "/":
                lang = normalise_lang((query.get("lang") or ["en"])[0])
                body = render_html(db.stats(), db.query_detections(), lang=lang).encode()
                self._send(200, body, "text/html; charset=utf-8")
            elif parsed.path == "/api/docs":
                lang = normalise_lang((query.get("lang") or ["en"])[0])
                self._send(200, render_api_docs(lang).encode(), "text/html; charset=utf-8")
            elif parsed.path == "/api/openapi.json":
                self._send(200, json.dumps(openapi_document()).encode(), "application/json")
            elif parsed.path == "/api/incidents":
                try:
                    window = int((query.get("window_minutes") or ["60"])[0])
                except ValueError:
                    window = 60
                incidents = group_incidents(db.query_detections(), window_minutes=window)
                payload = [i.to_dict() for i in incidents]
                self._send(200, json.dumps(payload).encode(), "application/json")
            elif parsed.path == "/api/stats":
                self._send(200, json.dumps(db.stats()).encode(), "application/json")
            elif parsed.path == "/api/detections":
                severity = (query.get("severity") or [None])[0]
                if severity and severity not in ("critical", "high", "medium", "low"):
                    self._send(400, b'{"error": "severity must be critical|high|medium|low"}', "application/json")
                    return
                rule_id = (query.get("rule_id") or [None])[0]
                user = (query.get("user") or [None])[0]
                dets = db.query_detections(severity=severity, rule_id=rule_id)
                if user:
                    dets = [d for d in dets if user.lower() in d.user.lower()]
                payload = [d.to_dict() for d in dets]
                self._send(200, json.dumps(payload).encode(), "application/json")
            elif parsed.path == "/health":
                self._send(200, b'{"status": "ok"}', "application/json")
            else:
                self._send(404, b'{"error": "not found"}', "application/json")

    return Handler


def make_server(db: DefenderDB, host: str = "127.0.0.1", port: int = 8080,
                auth_token: Optional[str] = None) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), make_handler(db, auth_token))


def serve(db: DefenderDB, host: str = "127.0.0.1", port: int = 8080) -> None:
    server = make_server(db, host, port)
    if not os.environ.get(AUTH_TOKEN_ENV):
        print(f"WARNING: {AUTH_TOKEN_ENV} is not set - dashboard has NO "
              "authentication. Trusted network / localhost only.")
    print(f"DefenderForge dashboard: http://{host}:{server.server_address[1]}/  (Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
