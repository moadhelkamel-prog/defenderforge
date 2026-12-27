"""IOC (indicator of compromise) threat-intel matching.

Loads indicators from JSON or CSV and matches them against parsed
Entra ID sign-in events:

* ``ip``     -- matched against the event source IP address.
* ``domain`` -- matched against the user principal name (email) domain,
  any domain-like application name, and domain fields present in the
  raw event (``appDomain``, ``domain``, ...).
* ``hash``   -- matched against hash fields present in the raw event
  (``sha256``, ``fileHash``, ...), when an export carries them.

MITRE ATT&CK mapping (deliberately conservative): a sign-in *from* a
known-bad IP/domain is evidence of an authentication attempt associated
with hostile infrastructure, not proof that command-and-control traffic
(T1071) occurred, so those matches map to **T1078 Valid Accounts**
(TA0001 Initial Access). A matched file hash in event metadata maps to
**T1105 Ingress Tool Transfer** (TA0011 Command and Control), again as
association context rather than proof of transfer. The matched IOC,
its source and severity are recorded in the detection evidence so an
analyst can judge confidence. Bundled example IOCs are synthetic
(RFC 5737 IPs, ``*.example`` domains, a fake all-zero-style hash).
"""
from __future__ import annotations

import csv
import io
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Union

from .models import Detection, SignInEvent

IOC_TYPES = ("ip", "domain", "hash")
SEVERITIES = ("critical", "high", "medium", "low")
_DOMAIN_RE = re.compile(r"^[a-z0-9][a-z0-9.-]*\.[a-z]{2,}$")


@dataclass(frozen=True)
class IOC:
    type: str
    value: str
    source: str = "unknown"
    severity: str = "high"
    description: str = ""

    def __post_init__(self):
        t = str(self.type).strip().lower()
        if t not in IOC_TYPES:
            raise ValueError(f"unsupported IOC type: {self.type!r} (use {IOC_TYPES})")
        value = str(self.value).strip()
        if not value:
            raise ValueError("IOC value must not be empty")
        if t in ("domain", "hash"):
            value = value.lower().rstrip(".")
        severity = str(self.severity or "high").strip().lower()
        if severity not in SEVERITIES:
            severity = "medium"
        object.__setattr__(self, "type", t)
        object.__setattr__(self, "value", value)
        object.__setattr__(self, "severity", severity)

    def to_dict(self) -> dict:
        return {"type": self.type, "value": self.value, "source": self.source,
                "severity": self.severity, "description": self.description}


def _ioc_from_record(record: dict) -> IOC:
    if not isinstance(record, dict):
        raise ValueError(f"IOC record must be an object, got {type(record).__name__}")
    return IOC(
        type=record.get("type", ""),
        value=record.get("value", ""),
        source=str(record.get("source") or "unknown"),
        severity=str(record.get("severity") or "high"),
        description=str(record.get("description") or ""),
    )


def parse_iocs_json(text: str) -> list[IOC]:
    """Parse IOC JSON: a list, or ``{"iocs": [...]}`` (extra keys ignored)."""
    data = json.loads(text)
    if isinstance(data, dict):
        records = data.get("iocs")
        if not isinstance(records, list):
            raise ValueError('IOC JSON object must contain an "iocs" list')
    elif isinstance(data, list):
        records = data
    else:
        raise ValueError("IOC JSON must be a list or an object with an 'iocs' list")
    return [_ioc_from_record(r) for r in records]


def parse_iocs_csv(text: str) -> list[IOC]:
    """Parse IOC CSV with header ``type,value,source,severity,description``."""
    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames or "type" not in reader.fieldnames or "value" not in reader.fieldnames:
        raise ValueError("IOC CSV needs a header row with at least type,value")
    return [_ioc_from_record({k: (v or "") for k, v in row.items() if k})
            for row in reader if any((v or "").strip() for v in row.values() if v)]


def load_iocs(path: Union[str, Path]) -> list[IOC]:
    """Load IOCs from a ``.json`` or ``.csv`` file (sniffed if no suffix)."""
    path = Path(path)
    text = path.read_text(encoding="utf-8")
    suffix = path.suffix.lower()
    if suffix == ".csv":
        return parse_iocs_csv(text)
    if suffix == ".json":
        return parse_iocs_json(text)
    return parse_iocs_json(text) if text.lstrip().startswith(("[", "{")) else parse_iocs_csv(text)


def _walk_strings(obj, key_hint=""):
    """Yield (key, string value) pairs from nested raw event data."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from _walk_strings(v, str(k))
    elif isinstance(obj, list):
        for v in obj:
            yield from _walk_strings(v, key_hint)
    elif isinstance(obj, str):
        yield key_hint, obj


def event_domains(event: SignInEvent) -> set[str]:
    """Domains associated with an event: UPN, app name, raw domain fields."""
    domains: set[str] = set()
    upn = event.user_principal_name or ""
    if "@" in upn:
        domains.add(upn.rsplit("@", 1)[1].strip().lower().rstrip("."))
    app = (event.app_display_name or "").strip().lower().rstrip(".")
    if _DOMAIN_RE.match(app):
        domains.add(app)
    for key, value in _walk_strings(event.raw or {}):
        if "domain" in key.lower():
            candidate = value.strip().lower().rstrip(".")
            if "@" in candidate:
                candidate = candidate.rsplit("@", 1)[1]
            if _DOMAIN_RE.match(candidate):
                domains.add(candidate)
    domains.discard("")
    return domains


def event_hashes(event: SignInEvent) -> set[str]:
    """Hash-looking values in raw fields whose key mentions hash/sha/md5."""
    out = set()
    for key, value in _walk_strings(event.raw or {}):
        lowered = key.lower()
        if any(hint in lowered for hint in ("hash", "sha1", "sha256", "sha512", "md5")):
            candidate = value.strip().lower()
            if re.fullmatch(r"[0-9a-f]{32,128}", candidate):
                out.add(candidate)
    return out


_MITRE = {
    "ip": ("TA0001 Initial Access", "T1078", "Valid Accounts"),
    "domain": ("TA0001 Initial Access", "T1078", "Valid Accounts"),
    "hash": ("TA0011 Command and Control", "T1105", "Ingress Tool Transfer"),
}


def match_iocs(events: Iterable[SignInEvent], iocs: Iterable[IOC]) -> list[Detection]:
    """Return one ``ioc-match`` detection per (event, matched IOC) pair."""
    by_type: dict[str, dict[str, IOC]] = {t: {} for t in IOC_TYPES}
    for ioc in iocs:
        by_type[ioc.type][ioc.value] = ioc
    detections: list[Detection] = []
    for event in events:
        matches: list[tuple[IOC, str]] = []
        ip_ioc = by_type["ip"].get((event.ip_address or "").strip())
        if ip_ioc:
            matches.append((ip_ioc, "ipAddress"))
        for domain in sorted(event_domains(event)):
            domain_ioc = by_type["domain"].get(domain)
            if domain_ioc:
                matches.append((domain_ioc, "domain"))
        for digest in sorted(event_hashes(event)):
            hash_ioc = by_type["hash"].get(digest)
            if hash_ioc:
                matches.append((hash_ioc, "hash"))
        for ioc, matched_field in matches:
            tactic, technique_id, technique_name = _MITRE[ioc.type]
            detections.append(Detection(
                rule_id="ioc-match",
                title=f"Sign-in matches threat-intel IOC ({ioc.type}: {ioc.value})",
                severity=ioc.severity,
                mitre_tactic=tactic,
                mitre_technique_id=technique_id,
                mitre_technique_name=technique_name,
                user=event.user,
                ip=event.ip_address,
                timestamp=event.created_at,
                evidence={
                    "ioc_type": ioc.type, "ioc_value": ioc.value,
                    "ioc_source": ioc.source, "matched_field": matched_field,
                    "event_id": event.id, "app": event.app_display_name,
                    "success": event.is_success,
                },
                description=(
                    f"{event.user} sign-in matched {ioc.type} IOC {ioc.value} "
                    f"from source '{ioc.source}'"
                    + (f": {ioc.description}" if ioc.description else ".")
                ),
            ))
    detections.sort(key=lambda d: (d.timestamp is None, d.timestamp, d.user, d.ip))
    return detections
