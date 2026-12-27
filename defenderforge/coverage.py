"""MITRE ATT&CK detection coverage score.

Computed from the real detection registry: the Detection-as-Code specs
(``detections/specs/*.json``) plus the curated Sentinel queries
(``detections/*.kql``), whose ``// MITRE ATT&CK:`` header lines are parsed
when the files are present. A code registry mirrors those headers as a
fallback for installed packages without the repo tree; a test asserts the
registry and the headers agree whenever the files exist.

The denominator is the 14 MITRE ATT&CK Enterprise tactics. This is a
breadth indicator for a lab toolkit — covering a tactic with one identity
detection is not production coverage of that tactic.
"""
from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path

# The 14 MITRE ATT&CK Enterprise tactics, in kill-chain order.
ENTERPRISE_TACTICS: list[tuple[str, str]] = [
    ("TA0043", "Reconnaissance"),
    ("TA0042", "Resource Development"),
    ("TA0001", "Initial Access"),
    ("TA0002", "Execution"),
    ("TA0003", "Persistence"),
    ("TA0004", "Privilege Escalation"),
    ("TA0005", "Defense Evasion"),
    ("TA0006", "Credential Access"),
    ("TA0007", "Discovery"),
    ("TA0008", "Lateral Movement"),
    ("TA0009", "Collection"),
    ("TA0011", "Command and Control"),
    ("TA0010", "Exfiltration"),
    ("TA0040", "Impact"),
]
TACTIC_NAME_TO_ID = {name: tid for tid, name in ENTERPRISE_TACTICS}
TOTAL_TACTICS = len(ENTERPRISE_TACTICS)  # 14

# Mirror of the curated detections/*.kql MITRE headers (fallback + cross-check).
# (file, [tactic names], technique_id)
CURATED_KQL_REGISTRY: list[tuple[str, list[str], str]] = [
    ("01-impossible-travel.kql", ["Defense Evasion", "Persistence"], "T1078"),
    ("02-mfa-fatigue.kql", ["Credential Access"], "T1621"),
    ("03-password-spray.kql", ["Credential Access"], "T1110.003"),
    ("04-legacy-authentication.kql", ["Defense Evasion", "Persistence"], "T1078"),
    ("05-privilege-role-assignment.kql", ["Privilege Escalation", "Persistence"], "T1098"),
    ("06-keyvault-secret-access-spike.kql", ["Credential Access"], "T1552.001"),
    ("07-nsg-rule-change.kql", ["Defense Evasion"], "T1562.004"),
    ("08-storage-public-access-enabled.kql", ["Exfiltration", "Collection"], "T1530"),
    ("09-vm-script-extension-execution.kql", ["Execution"], "T1059"),
    ("10-conditional-access-policy-change.kql", ["Defense Evasion"], "T1562.001"),
    ("11-brute-force-success-after-failures.kql", ["Credential Access"], "T1110"),
    ("12-risky-signin-success.kql", ["Initial Access", "Persistence"], "T1078"),
]

_HEADER_RE = re.compile(r"^//\s*MITRE ATT&CK:\s*(.+?)\s*-\s*(T\d{4}(?:\.\d{3})?)\b", re.M)


def parse_curated_kql(detections_dir: str | Path) -> list[tuple[str, list[str], str]]:
    """Parse (file, tactic names, technique_id) from curated KQL headers."""
    entries = []
    for path in sorted(Path(detections_dir).glob("*.kql")):
        match = _HEADER_RE.search(path.read_text(encoding="utf-8"))
        if not match:
            continue
        tactics = [t.strip() for t in match.group(1).split("/") if t.strip() in TACTIC_NAME_TO_ID]
        entries.append((path.name, tactics, match.group(2)))
    return entries


@dataclass
class TacticCoverage:
    tactic_id: str
    tactic: str
    techniques: list[str] = field(default_factory=list)
    detection_count: int = 0
    sources: list[str] = field(default_factory=list)


@dataclass
class CoverageReport:
    covered_tactics: int
    total_tactics: int
    percent: float
    per_tactic: list[TacticCoverage]
    spec_detections: int
    curated_detections: int

    @property
    def score(self) -> str:
        return f"{self.covered_tactics}/{self.total_tactics} tactics ({self.percent:.0f}%)"

    def to_dict(self) -> dict:
        return asdict(self)


def compute_coverage(specs: list[dict],
                     curated: list[tuple[str, list[str], str]] | None = None) -> CoverageReport:
    """Coverage from spec dicts + curated (file, tactics, technique) entries."""
    per: dict[str, TacticCoverage] = {
        tid: TacticCoverage(tactic_id=tid, tactic=name)
        for tid, name in ENTERPRISE_TACTICS
    }

    def add(tactic_id: str, technique_id: str, source: str) -> None:
        entry = per.get(tactic_id)
        if entry is None:
            return
        if technique_id not in entry.techniques:
            entry.techniques.append(technique_id)
        entry.detection_count += 1
        entry.sources.append(source)

    for spec in specs:
        add(spec["mitre"]["tactic_id"], spec["mitre"]["technique_id"],
            f"spec:{spec['id']}")
    curated = curated or []
    for filename, tactic_names, technique_id in curated:
        for name in tactic_names:
            add(TACTIC_NAME_TO_ID[name], technique_id, f"kql:{filename}")

    per_tactic = [per[tid] for tid, _ in ENTERPRISE_TACTICS]
    for entry in per_tactic:
        entry.techniques.sort()
        entry.sources.sort()
    covered = sum(1 for e in per_tactic if e.detection_count > 0)
    return CoverageReport(
        covered_tactics=covered,
        total_tactics=TOTAL_TACTICS,
        percent=100.0 * covered / TOTAL_TACTICS,
        per_tactic=per_tactic,
        spec_detections=len(specs),
        curated_detections=len(curated),
    )


def load_coverage(root: str | Path | None = None) -> CoverageReport:
    """Coverage from the repo tree when present, else specs-in-package fallback."""
    from .compiler import load_specs, repo_root  # local import: avoid cycle at module load

    root = Path(root) if root else repo_root()
    specs_dir = root / "detections" / "specs"
    if specs_dir.is_dir():
        specs = load_specs(specs_dir)
        curated = parse_curated_kql(root / "detections") or list(CURATED_KQL_REGISTRY)
    else:
        # Installed package without the repo: rebuild minimal specs from the
        # compiled config bundled in the package.
        payload = json.loads(
            (Path(__file__).resolve().parent / "generated_rules.json").read_text(encoding="utf-8"))
        specs = [{"id": rid, "mitre": rule["mitre"]}
                 for rid, rule in sorted(payload["rules"].items())]
        curated = list(CURATED_KQL_REGISTRY)
    return compute_coverage(specs, curated)


def badge_data(report: CoverageReport) -> dict:
    """Shields.io endpoint-badge JSON for docs/coverage.json."""
    if report.percent >= 75:
        color = "green"
    elif report.percent >= 50:
        color = "yellowgreen"
    elif report.percent >= 25:
        color = "yellow"
    else:
        color = "orange"
    return {
        "schemaVersion": 1,
        "label": "MITRE coverage",
        "message": report.score,
        "color": color,
    }


def format_coverage(report: CoverageReport) -> str:
    lines = [
        f"MITRE ATT&CK Enterprise coverage: {report.score} "
        f"({report.spec_detections} Detection-as-Code specs + "
        f"{report.curated_detections} curated KQL queries)",
        "Breadth indicator for this lab toolkit — one detection in a tactic "
        "is not production coverage of it.",
    ]
    for entry in report.per_tactic:
        mark = "x" if entry.detection_count else " "
        techniques = ", ".join(entry.techniques) or "—"
        lines.append(
            f"  [{mark}] {entry.tactic_id} {entry.tactic:<22} "
            f"{entry.detection_count:>2} detections  {techniques}")
    return "\n".join(lines)
