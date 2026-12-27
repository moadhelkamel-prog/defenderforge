"""Detection-as-Code compiler.

One declarative spec per detection (``detections/specs/<id>.json``) is the
single source of truth. From it this module deterministically generates:

* Sentinel KQL        -> ``detections/kql/<id>.kql``
* Sigma YAML          -> ``sigma/generated/<id>.yml``
* Python engine config -> ``defenderforge/generated_rules.json``
  (thresholds/windows/severity/MITRE, loadable as a ``DetectionConfig``)

Generated files carry a "do not edit manually" header. ``compile --check``
(in :mod:`defenderforge.cli`) regenerates everything in memory and fails if
the committed artifacts drift from the specs — the CI drift gate.

Stdlib only: Sigma YAML is rendered by hand (JSON-quoted scalars are valid
YAML), so no PyYAML dependency is introduced.

Honest limits: generated KQL is production-*style* but must be validated in
a real tenant (column availability, e.g. ``SessionId``/risk fields, varies
by licence and connector). Complex rules (impossible-travel geo maths,
success-after-failures sequencing) are templated from the aggregation type,
not free-form logic the spec can express.
"""
from __future__ import annotations

import json
import re
import uuid
from pathlib import Path

from .detections import DetectionConfig

GENERATED_HEADER_KQL = (
    "// GENERATED from detections/specs/{id}.json — do not edit manually.\n"
    "// Regenerate with: python -m defenderforge compile\n"
)
GENERATED_HEADER_SIGMA = (
    "# GENERATED from detections/specs/{id}.json — do not edit manually.\n"
    "# Regenerate with: python -m defenderforge compile\n"
)

SEVERITIES = ("critical", "high", "medium", "low")
AGGREGATION_TYPES = ("count", "distinct_count", "geo_speed", "token_multi_ip")
OPERATORS = ("eq", "ne", "in", "not_in", "gt", "gte", "lt", "lte")
_ID_RE = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
_TACTIC_ID_RE = re.compile(r"^TA\d{4}$")
_TECHNIQUE_ID_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
_FIELD_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")

# SigninLogs column -> Sigma (azure/signinlogs) field name.
EMPTY_KQL_STRING = '""'  # KQL empty-string literal (py<3.12 f-string safe)

SIGMA_FIELDS = {
    "ResultType": "resultType",
    "ClientAppUsed": "clientAppUsed",
    "RiskLevelAggregated": "riskLevelAggregated",
    "RiskState": "riskState",
    "UserPrincipalName": "userPrincipalName",
    "IPAddress": "ipAddress",
    "SessionId": "sessionId",
    "AppDisplayName": "appDisplayName",
    "TimeGenerated": "timeGenerated",
}


class SpecError(ValueError):
    """Raised when a detection spec fails validation (message names the file)."""


def repo_root() -> Path:
    """Repository root: cwd if it looks like the repo, else the package parent."""
    cwd = Path.cwd()
    if (cwd / "detections" / "specs").is_dir():
        return cwd
    return Path(__file__).resolve().parent.parent


def default_paths(root: Path | None = None) -> dict[str, Path]:
    root = root or repo_root()
    return {
        "specs_dir": root / "detections" / "specs",
        "out_kql": root / "detections" / "kql",
        "out_sigma": root / "sigma" / "generated",
        "out_python": Path(__file__).resolve().parent / "generated_rules.json",
    }


# --------------------------------------------------------------------------
# Loading / validation
# --------------------------------------------------------------------------
def validate_spec(spec: dict, source: str = "<spec>") -> dict:
    """Validate one spec dict; raise SpecError with a clear, located message."""
    def fail(msg: str):
        raise SpecError(f"{source}: {msg}")

    if not isinstance(spec, dict):
        fail("spec must be a JSON object")
    for key in ("id", "title", "description", "severity", "mitre", "source",
                "filters", "grouping", "aggregation", "evidence", "false_positives"):
        if key not in spec:
            fail(f"missing required field '{key}'")
    if not _ID_RE.match(str(spec["id"])):
        fail(f"id '{spec['id']}' must be kebab-case")
    if spec["severity"] not in SEVERITIES:
        fail(f"severity '{spec['severity']}' must be one of {SEVERITIES}")
    mitre = spec["mitre"]
    for key in ("tactic", "tactic_id", "technique_id", "technique"):
        if not mitre.get(key):
            fail(f"mitre.{key} is required")
    if not _TACTIC_ID_RE.match(mitre["tactic_id"]):
        fail(f"mitre.tactic_id '{mitre['tactic_id']}' must look like TA0006")
    if not _TECHNIQUE_ID_RE.match(mitre["technique_id"]):
        fail(f"mitre.technique_id '{mitre['technique_id']}' must look like T1110 or T1110.003")
    if spec["source"].get("table") != "SigninLogs":
        fail("source.table must be 'SigninLogs' (only supported table)")
    if not spec["source"].get("python_source"):
        fail("source.python_source is required")
    if not isinstance(spec["filters"], list):
        fail("filters must be a list")
    for f in spec["filters"]:
        if not _FIELD_RE.match(str(f.get("field", ""))):
            fail(f"filter field '{f.get('field')}' is not a valid column name")
        if f.get("operator") not in OPERATORS:
            fail(f"filter operator '{f.get('operator')}' must be one of {OPERATORS}")
        if "value" not in f:
            fail(f"filter on {f['field']} is missing 'value'")
        if f["operator"] in ("in", "not_in") and not isinstance(f["value"], list):
            fail(f"filter on {f['field']}: '{f['operator']}' needs a list value")
    if not spec["grouping"] or not all(_FIELD_RE.match(g) for g in spec["grouping"]):
        fail("grouping must be a non-empty list of column names")
    agg = spec["aggregation"]
    if agg.get("type") not in AGGREGATION_TYPES:
        fail(f"aggregation.type '{agg.get('type')}' must be one of {AGGREGATION_TYPES}")
    if not isinstance(agg.get("threshold"), (int, float)) or agg["threshold"] < 1:
        fail("aggregation.threshold must be a number >= 1")
    window = agg.get("window_minutes", None)
    if window is not None and (not isinstance(window, (int, float)) or window <= 0):
        fail("aggregation.window_minutes must be a positive number or null (single-event rule)")
    if agg["type"] in ("distinct_count", "token_multi_ip") and not agg.get("distinct_field"):
        fail(f"aggregation.distinct_field is required for type '{agg['type']}'")
    if not spec["evidence"]:
        fail("evidence must list at least one field")
    if not isinstance(spec["false_positives"], list) or not spec["false_positives"]:
        fail("false_positives must be a non-empty list")
    return spec


def load_specs(specs_dir: str | Path) -> list[dict]:
    """Load + validate every ``*.json`` spec in a directory, sorted by id."""
    specs_dir = Path(specs_dir)
    if not specs_dir.is_dir():
        raise SpecError(f"specs directory not found: {specs_dir}")
    specs, seen = [], set()
    for path in sorted(specs_dir.glob("*.json")):
        try:
            spec = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise SpecError(f"{path.name}: invalid JSON: {exc}") from exc
        validate_spec(spec, source=path.name)
        if spec["id"] != path.stem:
            raise SpecError(f"{path.name}: id '{spec['id']}' must match the file name")
        if spec["id"] in seen:
            raise SpecError(f"{path.name}: duplicate spec id '{spec['id']}'")
        seen.add(spec["id"])
        specs.append(spec)
    return sorted(specs, key=lambda s: s["id"])


# --------------------------------------------------------------------------
# KQL generation
# --------------------------------------------------------------------------
def _kql_value(value) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return repr(value)
    return json.dumps(str(value))


def _kql_filter(f: dict) -> str:
    field, op, value = f["field"], f["operator"], f["value"]
    if op == "eq":
        return f"| where {field} == {_kql_value(value)}"
    if op == "ne":
        return f"| where {field} != {_kql_value(value)}"
    if op in ("in", "not_in"):
        vals = ", ".join(_kql_value(v) for v in value)
        return f"| where {field} {'in' if op == 'in' else '!in'} ({vals})"
    symbol = {"gt": ">", "gte": ">=", "lt": "<", "lte": "<="}[op]
    return f"| where {field} {symbol} {_kql_value(value)}"


def _num(value) -> str:
    """Stable number formatting: 900 -> '900', 900.0 -> '900.0'."""
    return repr(value) if isinstance(value, float) else str(value)


def generate_kql(spec: dict) -> str:
    agg = spec["aggregation"]
    mitre = spec["mitre"]
    lines = [
        GENERATED_HEADER_KQL.format(id=spec["id"]).rstrip("\n"),
        f"// Name: {spec['title']}",
        f"// Description: {spec['description']}",
        f"// MITRE ATT&CK: {mitre['tactic']} ({mitre['tactic_id']}) - "
        f"{mitre['technique_id']} {mitre['technique']}",
        f"// Severity: {spec['severity'].capitalize()}",
        "// Required tables/connectors: SigninLogs (Microsoft Entra ID connector)",
        "// False positives / tuning notes: " + "; ".join(spec["false_positives"]) + ".",
        "// NOTE: generated query — validate columns/thresholds in your tenant before use.",
        "",
        "let Lookback = 1d;",
        f"let Threshold = {_num(agg['threshold'])};",
    ]
    if agg.get("window_minutes") is not None:
        lines.append(f"let WindowMinutes = {_num(agg['window_minutes'])};")
        lines.append("let Window = WindowMinutes * 1m;")
    extra = agg.get("extra") or {}
    if "min_distance_km" in extra:
        lines.append(f"let MinDistanceKm = {_num(extra['min_distance_km'])};")
    if "max_per_user" in extra:
        lines.append(f"let MaxPerUser = {_num(extra['max_per_user'])};")
    lines.append("SigninLogs")
    lines.append("| where TimeGenerated > ago(Lookback)")
    lines.extend(_kql_filter(f) for f in spec["filters"])

    grouping = ", ".join(spec["grouping"])
    account = "UserPrincipalName" if "UserPrincipalName" in spec["grouping"] else None
    ip = "IPAddress" if "IPAddress" in spec["grouping"] else None
    normalised = [
        f'          RuleId = "{spec["id"]}",',
        f'          Severity = "{spec["severity"].capitalize()}",',
        f'          MitreTactic = "{mitre["tactic_id"]} {mitre["tactic"]}",',
        f'          MitreTechniqueId = "{mitre["technique_id"]}",',
        f'          MitreTechnique = "{mitre["technique"]}",',
    ]

    if agg["type"] == "geo_speed":
        lines += [
            "| extend Latitude = todouble(LocationDetails.geoCoordinates.latitude),",
            "         Longitude = todouble(LocationDetails.geoCoordinates.longitude),",
            "         City = tostring(LocationDetails.city),",
            "         Country = tostring(LocationDetails.countryOrRegion)",
            "| where isnotempty(Latitude) and isnotempty(Longitude)",
            "| sort by UserPrincipalName asc, TimeGenerated asc",
            "| extend PrevTime = prev(TimeGenerated), PrevUser = prev(UserPrincipalName),",
            "         PrevIP = prev(IPAddress), PrevLat = prev(Latitude),",
            "         PrevLon = prev(Longitude), PrevCity = prev(City),",
            "         PrevCountry = prev(Country)",
            "| where UserPrincipalName == PrevUser and isnotempty(PrevTime)",
            "| extend ElapsedHours = datetime_diff('second', TimeGenerated, PrevTime) / 3600.0,",
            "         DistanceKm = geo_distance_2points(Longitude, Latitude, PrevLon, PrevLat) / 1000.0",
            "| where ElapsedHours > 0",
            "| extend SpeedKmh = DistanceKm / ElapsedHours",
            "| where DistanceKm > MinDistanceKm and SpeedKmh > Threshold",
            "| project TimeGenerated,",
            "          Account = UserPrincipalName,",
            "          IPAddress,",
            "          PreviousIPAddress = PrevIP,",
            "          DistanceKm = round(DistanceKm, 1),",
            "          SpeedKmh = round(SpeedKmh, 1),",
            *normalised,
            f'          Description = strcat("{spec["title"]}: ", UserPrincipalName,',
            '                               " travelled ", round(DistanceKm, 0), " km at ",',
            '                               round(SpeedKmh, 0), " km/h")',
        ]
    elif agg["type"] in ("distinct_count", "token_multi_ip"):
        distinct = agg["distinct_field"]
        lines += [
            f"| summarize AttemptsPerDistinct = count() by {grouping}, {distinct}, bin(TimeGenerated, Window)",
            f"| summarize DistinctCount = dcount({distinct}),",
            "            EventCount = sum(AttemptsPerDistinct),",
            "            MaxPerDistinct = max(AttemptsPerDistinct),",
            f"            DistinctValues = make_set({distinct}, 25)",
            f"        by {grouping}, TimeGenerated",
            "| where DistinctCount >= Threshold"
            + (" and MaxPerDistinct <= MaxPerUser" if "max_per_user" in extra else ""),
            "| project TimeGenerated,",
            f"          Account = {account or ('tostring(DistinctValues[0])' if distinct == 'UserPrincipalName' else EMPTY_KQL_STRING)},",
            f"          IPAddress = {ip or ('tostring(DistinctValues[0])' if distinct == 'IPAddress' else EMPTY_KQL_STRING)},",
            "          EventCount,",
            "          DistinctCount,",
            "          DistinctValues,",
            "          Threshold,",
            "          WindowMinutes,",
            *normalised,
            f'          Description = strcat("{spec["title"]} (", DistinctCount,',
            '                               " distinct values in ", WindowMinutes, " min)")',
        ]
    elif agg["type"] == "count" and extra.get("requires_success_after"):
        # Templated sequencing: failures (filters above) joined to a later success.
        lines += [
            "| summarize FailureCount = count(),",
            "            FirstFailure = min(TimeGenerated),",
            "            LastFailure = max(TimeGenerated),",
            "            FailureIPs = make_set(IPAddress, 10)",
            f"        by {grouping}, bin(TimeGenerated, Window)",
            "| where FailureCount >= Threshold",
            "| join kind=inner (",
            "    SigninLogs",
            "    | where TimeGenerated > ago(Lookback) and ResultType == 0",
            "    | project SuccessTime = TimeGenerated, UserPrincipalName, SuccessIP = IPAddress",
            "  ) on UserPrincipalName",
            "| where SuccessTime > LastFailure and SuccessTime - FirstFailure <= Window",
            "| project TimeGenerated = SuccessTime,",
            f'          Account = {account or EMPTY_KQL_STRING},',
            "          IPAddress = SuccessIP,",
            "          EventCount = FailureCount,",
            "          FailureIPs,",
            "          Threshold,",
            "          WindowMinutes,",
            *normalised,
            f'          Description = strcat("{spec["title"]}: ", FailureCount,',
            '                               " failures before a success within ",',
            '                               WindowMinutes, " min")',
        ]
    elif agg["type"] == "count" and agg["threshold"] > 1:
        lines += [
            "| summarize EventCount = count(),",
            "            FirstSeen = min(TimeGenerated),",
            "            LastSeen = max(TimeGenerated),",
            "            IPAddresses = make_set(IPAddress, 10),",
            "            ResultTypes = make_set(ResultType, 10)",
            f"        by {grouping}, bin(TimeGenerated, Window)",
            "| where EventCount >= Threshold",
            "| project TimeGenerated = LastSeen,",
            f'          Account = {account or EMPTY_KQL_STRING},',
            f'          IPAddress = {ip or EMPTY_KQL_STRING},',
            "          EventCount,",
            "          FirstSeen,",
            "          LastSeen,",
            "          Threshold,",
            "          WindowMinutes,",
            *normalised,
            f'          Description = strcat("{spec["title"]}: ", EventCount,',
            '                               " events in ", WindowMinutes, " min")',
        ]
    else:  # single-event rule (count, threshold 1)
        evidence = ", ".join(spec["evidence"])
        lines += [
            f"| project {evidence},",
            f'          Account = {account or EMPTY_KQL_STRING},',
            "          Threshold,",
            *normalised,
            f'          Description = "{spec["title"]}"',
        ]
    lines.append("| sort by TimeGenerated desc")
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------
# Sigma generation
# --------------------------------------------------------------------------
def _yaml_scalar(value) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return _num(value)
    return json.dumps(str(value))  # JSON double-quoted strings are valid YAML


def _sigma_field(field: str) -> str:
    return SIGMA_FIELDS.get(field, field[0].lower() + field[1:])


def generate_sigma(spec: dict) -> str:
    agg = spec["aggregation"]
    mitre = spec["mitre"]
    rule_uuid = uuid.uuid5(uuid.NAMESPACE_DNS, f"defenderforge.detection.{spec['id']}")
    tactic_slug = mitre["tactic"].lower().replace(" ", "_")
    lines = [
        GENERATED_HEADER_SIGMA.format(id=spec["id"]).rstrip("\n"),
        f"title: {_yaml_scalar(spec['title'])}",
        f"id: {rule_uuid}",
        "status: experimental",
        f"description: {_yaml_scalar(spec['description'])}",
        "references:",
        f"    - https://attack.mitre.org/techniques/{mitre['technique_id'].replace('.', '/')}/",
        "author: DefenderForge lab (generated)",
        "logsource:",
        "    product: azure",
        "    service: signinlogs",
        "detection:",
    ]
    positive = [f for f in spec["filters"] if f["operator"] in ("eq", "in", "gt", "gte", "lt", "lte")]
    negative = [f for f in spec["filters"] if f["operator"] in ("ne", "not_in")]
    if not positive:
        # No positive single-event filter (e.g. token-replay, or only a
        # negative filter): anchor the selection on the grouping field so
        # the aggregation / "and not filter" condition has a selection.
        anchor = _sigma_field(spec["grouping"][0])
        lines += ["    selection:", f"        {anchor}|exists: true"]
    if positive:
        lines.append("    selection:")
        for f in positive:
            name = _sigma_field(f["field"])
            if f["operator"] == "in":
                lines.append(f"        {name}:")
                lines += [f"            - {_yaml_scalar(v)}" for v in f["value"]]
            elif f["operator"] == "eq":
                lines.append(f"        {name}: {_yaml_scalar(f['value'])}")
            else:
                mod = {"gt": "gt", "gte": "gte", "lt": "lt", "lte": "lte"}[f["operator"]]
                lines.append(f"        {name}|{mod}: {_yaml_scalar(f['value'])}")
    if negative:
        lines.append("    filter:")
        for f in negative:
            name = _sigma_field(f["field"])
            if f["operator"] == "not_in":
                lines.append(f"        {name}:")
                lines += [f"            - {_yaml_scalar(v)}" for v in f["value"]]
            else:
                lines.append(f"        {name}: {_yaml_scalar(f['value'])}")
    base_condition = "selection and not filter" if negative else "selection"
    if agg.get("window_minutes") is not None and agg["type"] != "geo_speed":
        lines.append(f"    timeframe: {_num(agg['window_minutes'])}m")
    group_sigma = ", ".join(_sigma_field(g) for g in spec["grouping"])
    agg_base = f"({base_condition})" if negative else base_condition
    if agg["type"] == "count" and agg["threshold"] > 1:
        condition = f"{agg_base} | count() by {group_sigma} >= {_num(agg['threshold'])}"
    elif agg["type"] in ("distinct_count", "token_multi_ip"):
        distinct = _sigma_field(agg["distinct_field"])
        condition = (f"{agg_base} | count({distinct}) by {group_sigma} "
                     f">= {_num(agg['threshold'])}")
    else:
        condition = base_condition
        if agg["type"] == "geo_speed":
            lines.append("    # NOTE: geo-speed correlation cannot be expressed in plain Sigma;")
            lines.append("    # this selection is the input stream for a correlation rule / KQL query.")
    lines.append(f"    condition: {condition}")
    lines.append("falsepositives:")
    lines += [f"    - {_yaml_scalar(fp)}" for fp in spec["false_positives"]]
    lines.append(f"level: {spec['severity']}")
    lines.append("tags:")
    lines.append(f"    - attack.{tactic_slug}")
    lines.append(f"    - attack.{mitre['technique_id'].lower()}")
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------
# Python config generation
# --------------------------------------------------------------------------
def _config_values(spec: dict) -> dict:
    """Map spec values onto DetectionConfig field names via aggregation.config_keys."""
    agg = spec["aggregation"]
    values = {}
    for source_key, config_key in (agg.get("config_keys") or {}).items():
        if source_key.startswith("extra."):
            values[config_key] = (agg.get("extra") or {})[source_key[len("extra."):]]
        else:
            values[config_key] = agg[source_key]
    return values


def generate_python_config(specs: list[dict]) -> str:
    rules = {}
    merged: dict = {}
    for spec in specs:
        config = _config_values(spec)
        merged.update(config)
        rules[spec["id"]] = {
            "title": spec["title"],
            "severity": spec["severity"],
            "mitre": spec["mitre"],
            "aggregation": {
                "type": spec["aggregation"]["type"],
                "threshold": spec["aggregation"]["threshold"],
                "window_minutes": spec["aggregation"].get("window_minutes"),
            },
            "config": config,
        }
    payload = {
        "_generated": "GENERATED from detections/specs/*.json — do not edit manually. "
                      "Regenerate with: python -m defenderforge compile",
        "detection_config": merged,
        "rules": rules,
    }
    return json.dumps(payload, indent=2, sort_keys=True) + "\n"


def load_compiled_config(path: str | Path | None = None) -> DetectionConfig:
    """Load generated_rules.json as a DetectionConfig (unknown keys ignored)."""
    path = Path(path) if path else Path(__file__).resolve().parent / "generated_rules.json"
    payload = json.loads(path.read_text(encoding="utf-8"))
    known = set(DetectionConfig.__dataclass_fields__)
    values = {k: v for k, v in payload.get("detection_config", {}).items() if k in known}
    return DetectionConfig(**values)


# --------------------------------------------------------------------------
# Compile / drift check
# --------------------------------------------------------------------------
def render_all(specs: list[dict]) -> dict[str, str]:
    """Return {relative artifact name: content} for every generated file."""
    artifacts: dict[str, str] = {}
    for spec in specs:
        artifacts[f"kql/{spec['id']}.kql"] = generate_kql(spec)
        artifacts[f"sigma/{spec['id']}.yml"] = generate_sigma(spec)
    artifacts["python/generated_rules.json"] = generate_python_config(specs)
    return artifacts


def _artifact_paths(out_kql: Path, out_sigma: Path, out_python: Path) -> dict[str, Path]:
    return {"kql": Path(out_kql), "sigma": Path(out_sigma), "python": Path(out_python)}


def compile_all(specs_dir, out_kql, out_sigma, out_python) -> list[Path]:
    """Generate KQL + Sigma + Python config from specs; return written paths."""
    specs = load_specs(specs_dir)
    bases = _artifact_paths(Path(out_kql), Path(out_sigma), Path(out_python))
    written: list[Path] = []
    for rel, content in sorted(render_all(specs).items()):
        kind, name = rel.split("/", 1)
        target = bases[kind] if kind == "python" else bases[kind] / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        written.append(target)
    return written


def check_drift(specs_dir, out_kql, out_sigma, out_python) -> list[str]:
    """Return names of generated artifacts that differ from the specs (or are missing)."""
    specs = load_specs(specs_dir)
    bases = _artifact_paths(Path(out_kql), Path(out_sigma), Path(out_python))
    drifted: list[str] = []
    for rel, content in sorted(render_all(specs).items()):
        kind, name = rel.split("/", 1)
        target = bases[kind] if kind == "python" else bases[kind] / name
        if not target.exists() or target.read_text(encoding="utf-8") != content:
            drifted.append(str(target))
    return drifted
