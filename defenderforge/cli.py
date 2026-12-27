"""Command-line interface: demo / analyze / serve / report / compile / cost /
coverage / incidents / export-stix / export-demo / mutate."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .compiler import SpecError, check_drift, compile_all, default_paths
from .cost import estimate_monthly_cost, format_estimate
from .coverage import badge_data, format_coverage, load_coverage
from .dashboard import render_html, serve as serve_dashboard
from .db import DefenderDB
from .demo import seed_demo
from .detections import run_all
from .mutation import render_markdown, render_text, run_mutation_suite
from .parser import parse_file
from .incidents import build_incidents, load_suppressions
from .ioc import load_iocs, match_iocs
from .plugins import load_and_run as run_plugin_dir
from .report import detections_to_csv, detections_to_json, summarise, write_report
from .report_html import render_html_report
from .stix import build_bundle, bundle_to_json, validate_bundle


def _cmd_demo(args) -> int:
    db = DefenderDB(":memory:" if args.memory or not args.db else args.db)
    if args.db and not args.memory:
        db.clear()
    events, detections = seed_demo(db)
    print("DefenderForge demo — SYNTHETIC data (@contoso.example, RFC 5737 IPs)")
    print(summarise(detections, total_events=len(events)))
    if args.serve:
        serve_dashboard(db, host=args.host, port=args.port)
    elif not args.memory and not args.db:
        print("\nTip: `defenderforge demo --serve` opens the dashboard; "
              "`--db demo.db` persists the synthetic dataset.")
    db.close()
    return 0


def _cmd_analyze(args) -> int:
    try:
        events = parse_file(args.file)
    except (OSError, ValueError) as exc:
        print(f"error: cannot parse {args.file}: {exc}", file=sys.stderr)
        return 2
    detections = run_all(events)
    if getattr(args, "iocs", None):
        try:
            ioc_detections = match_iocs(events, load_iocs(args.iocs))
        except (OSError, ValueError) as exc:
            print(f"error: cannot load IOCs {args.iocs}: {exc}", file=sys.stderr)
            return 2
        detections = detections + ioc_detections
        print(f"IOC matches     : {len(ioc_detections)} (from {args.iocs})")
    if getattr(args, "plugins", None):
        plugin_detections, plugin_errors = run_plugin_dir(events, args.plugins)
        detections = detections + plugin_detections
        print(f"Plugin detections: {len(plugin_detections)} (from {args.plugins})")
        for err in plugin_errors:
            print(f"  plugin error: {err['plugin']}: {err['error']}", file=sys.stderr)
    print(summarise(detections, total_events=len(events)))
    if args.db:
        db = DefenderDB(args.db)
        db.clear()
        db.insert_events(events)
        db.insert_detections(detections)
        db.close()
        print(f"Stored in {args.db}")
    if args.report:
        if args.report in ("json", "csv"):
            out = Path(f"detections.{args.report}")
            fmt = args.report
        else:
            out, fmt = Path(args.report), ""
        write_report(detections, out, fmt)
        print(f"Report written: {out}")
    return 0


def _cmd_serve(args) -> int:
    if args.db and Path(args.db).exists():
        db = DefenderDB(args.db)
        if db.stats()["total_events"] == 0:
            print("Database is empty — seeding synthetic demo data.")
            seed_demo(db)
    elif args.db:
        db = DefenderDB(args.db)
        print("New database — seeding synthetic demo data.")
        seed_demo(db)
    else:
        db = DefenderDB(":memory:")
        print("No --db given — serving synthetic demo data (in memory).")
        seed_demo(db)
    serve_dashboard(db, host=args.host, port=args.port)
    db.close()
    return 0


def _cmd_report(args) -> int:
    if not args.db or not Path(args.db).exists():
        print("error: report needs an existing --db (run analyze --db or demo --db first)",
              file=sys.stderr)
        return 2
    db = DefenderDB(args.db)
    detections = db.query_detections(severity=args.severity, rule_id=args.rule_id)
    if args.format == "html":
        out = Path(args.output or "incident-report.html")
        incidents, _s = build_incidents(detections)
        out.write_text(render_html_report(db.stats(), detections, incidents),
                       encoding="utf-8")
        db.close()
        print(f"Report written: {out} ({len(detections)} detections)")
        return 0
    if args.format == "stix":
        incidents, _stats = build_incidents(detections)
        bundle = build_bundle(detections, incidents=incidents)
        problems = validate_bundle(bundle)
        if problems:
            db.close()
            print(f"error: STIX bundle invalid: {problems}", file=sys.stderr)
            return 2
        db.close()
        if args.output:
            Path(args.output).write_text(bundle_to_json(bundle) + "\n", encoding="utf-8")
            print(f"Report written: {args.output} ({len(bundle['objects'])} STIX objects)")
        else:
            print(bundle_to_json(bundle))
        return 0
    db.close()
    if args.output:
        write_report(detections, args.output, args.format)
        print(f"Report written: {args.output} ({len(detections)} detections)")
    elif args.format == "csv":
        print(detections_to_csv(detections), end="")
    else:
        print(detections_to_json(detections))
    return 0


def _cmd_compile(args) -> int:
    paths = default_paths()
    try:
        if args.check:
            drifted = check_drift(**paths)
            # The coverage badge is generated too; check it when docs/ exists.
            badge_path = paths["specs_dir"].parent.parent / "docs" / "coverage.json"
            if badge_path.parent.is_dir():
                expected = json.dumps(badge_data(load_coverage()), indent=2) + "\n"
                if not badge_path.exists() or badge_path.read_text(encoding="utf-8") != expected:
                    drifted.append(str(badge_path))
            if drifted:
                print("Generated artifacts are out of date with detections/specs/:",
                      file=sys.stderr)
                for path in drifted:
                    print(f"  drift: {path}", file=sys.stderr)
                print("Run: python -m defenderforge compile", file=sys.stderr)
                return 1
            print("OK: generated KQL/Sigma/Python artifacts match detections/specs/")
            return 0
        written = compile_all(**paths)
        badge_path = paths["specs_dir"].parent.parent / "docs" / "coverage.json"
        if badge_path.parent.is_dir():
            badge_path.write_text(
                json.dumps(badge_data(load_coverage()), indent=2) + "\n", encoding="utf-8")
            written.append(badge_path)
    except SpecError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    for path in written:
        print(f"generated: {path}")
    print(f"Compiled {len(written)} artifacts from detections/specs/")
    return 0


def _cmd_cost(args) -> int:
    try:
        est = estimate_monthly_cost(
            events_per_day=args.events_per_day,
            avg_event_kb=args.avg_event_kb,
            retention_days=args.retention_days,
            price_per_gb=args.price_per_gb,
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(format_estimate(est))
    return 0


def _cmd_coverage(args) -> int:
    try:
        report = load_coverage()
    except (SpecError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(format_coverage(report))
    return 0


def _cmd_incidents(args) -> int:
    if args.db:
        if not Path(args.db).exists():
            print("error: incidents --db needs an existing database", file=sys.stderr)
            return 2
        db = DefenderDB(args.db)
        detections = db.query_detections()
        db.close()
    else:
        print("No --db given — grouping synthetic demo detections.")
        db = DefenderDB(":memory:")
        _events, detections = seed_demo(db)
        db.close()
    suppressions = []
    if args.suppressions:
        try:
            suppressions = load_suppressions(args.suppressions)
        except (OSError, ValueError) as exc:
            print(f"error: cannot load suppressions: {exc}", file=sys.stderr)
            return 2
    incidents, stats = build_incidents(
        detections, window_minutes=args.window_minutes,
        dedup_window_minutes=args.dedup_window_minutes, suppressions=suppressions)
    if args.format == "json":
        print(json.dumps({"stats": {k: v for k, v in stats.items()
                                     if k != "suppressed_detail"},
                          "suppressed": stats["suppressed_detail"],
                          "incidents": [i.to_dict() for i in incidents]}, indent=2))
        return 0
    print(f"Detections: {stats['input_detections']}  suppressed: {stats['suppressed']}"
          f"  deduplicated: {stats['deduplicated']}  incidents: {stats['incidents']}")
    for incident in incidents:
        print(f"{incident.id} [{incident.severity}] {incident.title} "
              f"({len(incident.detections)} detections, "
              f"{incident.first_seen} -> {incident.last_seen})")
    return 0


def _cmd_export_stix(args) -> int:
    if args.db:
        if not Path(args.db).exists():
            print("error: export-stix --db needs an existing database", file=sys.stderr)
            return 2
        db = DefenderDB(args.db)
        detections = db.query_detections()
        db.close()
    else:
        print("No --db given — exporting synthetic demo detections.", file=sys.stderr)
        db = DefenderDB(":memory:")
        _events, detections = seed_demo(db)
        db.close()
    iocs = []
    if args.iocs:
        try:
            iocs = load_iocs(args.iocs)
        except (OSError, ValueError) as exc:
            print(f"error: cannot load IOCs {args.iocs}: {exc}", file=sys.stderr)
            return 2
    incidents, _stats = build_incidents(detections)
    bundle = build_bundle(detections, iocs=iocs, incidents=incidents)
    problems = validate_bundle(bundle)
    if problems:
        print(f"error: STIX bundle invalid: {problems}", file=sys.stderr)
        return 2
    if args.output:
        Path(args.output).write_text(bundle_to_json(bundle) + "\n", encoding="utf-8")
        print(f"STIX bundle written: {args.output} ({len(bundle['objects'])} objects)")
    else:
        print(bundle_to_json(bundle))
    return 0


def _cmd_export_demo(args) -> int:
    """Render the synthetic demo dashboard to a static HTML file (Pages)."""
    db = DefenderDB(":memory:")
    seed_demo(db)
    body = render_html(db.stats(), db.query_detections(), lang=args.lang)
    db.close()
    banner = ("<!-- Static DefenderForge demo snapshot: SYNTHETIC data "
              "(@contoso.example, RFC 5737 IPs). Regenerate with: "
              "python -m defenderforge export-demo -->\n")
    out = Path(args.out)
    if out.parent and str(out.parent) not in ("", "."):
        out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(banner + body, encoding="utf-8")
    print(f"Static demo written: {out} (synthetic data, lang={args.lang})")
    return 0


def _cmd_mutate(args) -> int:
    report = run_mutation_suite(seed=args.seed)
    if args.format == "json":
        content = json.dumps(report, indent=2) + "\n"
    elif args.format == "md":
        content = render_markdown(report)
    else:
        content = render_text(report)
    if args.out:
        Path(args.out).write_text(content, encoding="utf-8")
        print(f"Mutation report written: {args.out}")
    else:
        print(content, end="")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="defenderforge",
        description="Entra ID sign-in detection lab (synthetic demo data included).")
    parser.add_argument("--version", action="version", version=f"defenderforge {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("demo", help="seed synthetic data, print summary (optionally serve)")
    p.add_argument("--memory", action="store_true", help="keep data in memory only")
    p.add_argument("--db", help="persist synthetic dataset to this SQLite file")
    p.add_argument("--serve", action="store_true", help="serve the dashboard after seeding")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8080)
    p.set_defaults(func=_cmd_demo)

    p = sub.add_parser("analyze", help="analyse an Entra sign-in JSON export")
    p.add_argument("file", help="sign-in JSON file (list or {\"value\": [...]})")
    p.add_argument("--db", help="store events+detections in this SQLite file")
    p.add_argument("--report", help="'json', 'csv', or an output path (.json/.csv)")
    p.add_argument("--iocs", help="IOC file (.json/.csv) to match against events")
    p.add_argument("--plugins", help="directory of custom detection plugins (.py)")
    p.set_defaults(func=_cmd_analyze)

    p = sub.add_parser("serve", help="serve the dashboard")
    p.add_argument("--db", help="SQLite file (synthetic demo seeded if empty/new)")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8080)
    p.set_defaults(func=_cmd_serve)

    p = sub.add_parser("report", help="export detections from a database")
    p.add_argument("--db", required=True)
    p.add_argument("--format", choices=["json", "csv", "html", "stix"], default="json")
    p.add_argument("--output", help="write to file instead of stdout")
    p.add_argument("--severity", choices=["critical", "high", "medium", "low"])
    p.add_argument("--rule-id")
    p.set_defaults(func=_cmd_report)

    p = sub.add_parser("compile",
                       help="compile detections/specs/*.json to KQL + Sigma + Python config")
    p.add_argument("--check", action="store_true",
                   help="exit non-zero if generated artifacts drift from the specs (CI gate)")
    p.set_defaults(func=_cmd_compile)

    p = sub.add_parser("cost", help="estimate Sentinel ingestion cost (assumptions printed)")
    p.add_argument("--events-per-day", type=float, required=True)
    p.add_argument("--avg-event-kb", type=float, default=2.0)
    p.add_argument("--retention-days", type=int, default=90)
    p.add_argument("--price-per-gb", type=float, default=None,
                   help="override combined Log Analytics + Sentinel $/GB assumption")
    p.set_defaults(func=_cmd_cost)

    p = sub.add_parser("coverage", help="print MITRE ATT&CK tactic coverage score")
    p.set_defaults(func=_cmd_coverage)

    p = sub.add_parser("incidents", help="group detections into incidents (dedup + suppression)")
    p.add_argument("--db", help="SQLite file (synthetic demo if omitted)")
    p.add_argument("--window-minutes", type=int, default=60)
    p.add_argument("--dedup-window-minutes", type=int, default=60)
    p.add_argument("--suppressions", help="suppression rules JSON file")
    p.add_argument("--format", choices=["text", "json"], default="text")
    p.set_defaults(func=_cmd_incidents)

    p = sub.add_parser("export-stix", help="export detections/incidents as a STIX 2.1 bundle")
    p.add_argument("--db", help="SQLite file (synthetic demo if omitted)")
    p.add_argument("--iocs", help="IOC file (.json/.csv) to include as indicators")
    p.add_argument("--output", "-o", help="write bundle to file instead of stdout")
    p.set_defaults(func=_cmd_export_stix)

    p = sub.add_parser("export-demo", help="render synthetic demo dashboard to static HTML")
    p.add_argument("--out", default="docs/demo/index.html")
    p.add_argument("--lang", choices=["en", "fr"], default="en")
    p.set_defaults(func=_cmd_export_demo)

    p = sub.add_parser("mutate",
                       help="detection mutation testing: adversary variants vs rules "
                            "(synthetic lab measurement)")
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--format", choices=["text", "json", "md"], default="text")
    p.add_argument("--out", help="write report to this file instead of stdout")
    p.set_defaults(func=_cmd_mutate)
    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
