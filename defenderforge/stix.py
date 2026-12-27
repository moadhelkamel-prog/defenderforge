"""STIX 2.1 export of DefenderForge detections / incidents / IOCs.

Produces a deterministic STIX bundle (stdlib only):

* one ``identity`` for DefenderForge,
* one ``indicator`` per IOC (or, without IOCs, per distinct
  detection IP/user pattern) with a STIX pattern,
* ``ipv4-addr`` / ``user-account`` SCOs and one ``observed-data``
  per detection referencing them,
* one ``report`` per incident (or a single report for all
  detections) referencing the observed data and indicators,
* ``relationship`` objects linking observed-data to indicators.

IDs are ``uuid5`` over stable keys, and timestamps derive from the
detections (falling back to a fixed epoch), so re-exporting the same
data yields byte-identical IDs. This is a lab export of synthetic /
locally analysed data, not a threat-intel feed.
"""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Optional, Union

from .incidents import Incident
from .ioc import IOC
from .models import Detection

NAMESPACE = uuid.uuid5(uuid.NAMESPACE_URL, "https://defenderforge.example/stix")
FALLBACK_TIME = datetime(2026, 1, 1, tzinfo=timezone.utc)
IDENTITY_NAME = "DefenderForge (synthetic-data lab)"


def stix_id(object_type: str, key: str) -> str:
    return f"{object_type}--{uuid.uuid5(NAMESPACE, f'{object_type}:{key}')}"


def _ts(value: Optional[datetime]) -> str:
    dt = value or FALLBACK_TIME
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _quote(value: str) -> str:
    return "'" + str(value).replace("\\", "\\\\").replace("'", "\\'") + "'"


def indicator_pattern(ioc: IOC) -> str:
    if ioc.type == "ip":
        return f"[ipv4-addr:value = {_quote(ioc.value)}]"
    if ioc.type == "domain":
        return f"[domain-name:value = {_quote(ioc.value)}]"
    algo = {32: "MD5", 40: "SHA-1", 64: "SHA-256", 128: "SHA-512"}.get(len(ioc.value), "SHA-256")
    return f"[file:hashes.{_quote(algo)} = {_quote(ioc.value)}]"


def _base(object_type: str, key: str, when: Optional[datetime], identity_id: str) -> dict:
    stamp = _ts(when)
    return {
        "type": object_type,
        "spec_version": "2.1",
        "id": stix_id(object_type, key),
        "created": stamp,
        "modified": stamp,
        "created_by_ref": identity_id,
    }


def build_bundle(detections: Iterable[Detection],
                 iocs: Iterable[IOC] = (),
                 incidents: Iterable[Incident] = ()) -> dict:
    detections = list(detections)
    iocs = list(iocs)
    incidents = list(incidents)
    stamps = [d.timestamp for d in detections if d.timestamp]
    bundle_time = min(stamps) if stamps else FALLBACK_TIME
    identity_id = stix_id("identity", IDENTITY_NAME)
    objects: list[dict] = [{
        "type": "identity", "spec_version": "2.1", "id": identity_id,
        "created": _ts(bundle_time), "modified": _ts(bundle_time),
        "name": IDENTITY_NAME, "identity_class": "organization",
        "description": "DefenderForge lab export. Bundled demo data is synthetic.",
    }]

    # Indicators: from IOCs when supplied, else from detection IPs/users.
    indicator_ids_by_key: dict[str, str] = {}
    if iocs:
        for ioc in iocs:
            obj = _base("indicator", f"ioc:{ioc.type}:{ioc.value}", bundle_time, identity_id)
            obj.update({
                "name": f"IOC {ioc.type}: {ioc.value}",
                "description": ioc.description or f"Threat-intel IOC from {ioc.source}.",
                "indicator_types": ["malicious-activity"],
                "pattern": indicator_pattern(ioc),
                "pattern_type": "stix",
                "valid_from": _ts(bundle_time),
                "labels": [f"severity:{ioc.severity}", f"source:{ioc.source}"],
            })
            objects.append(obj)
            indicator_ids_by_key[f"{ioc.type}:{ioc.value}"] = obj["id"]
    else:
        seen: set[str] = set()
        for d in detections:
            if d.ip:
                key, pattern, name = f"ip:{d.ip}", f"[ipv4-addr:value = {_quote(d.ip)}]", f"Detection source IP {d.ip}"
            elif d.user:
                key = f"user:{d.user}"
                pattern = f"[user-account:account_login = {_quote(d.user)}]"
                name = f"Detection user {d.user}"
            else:
                continue
            if key in seen:
                continue
            seen.add(key)
            obj = _base("indicator", key, d.timestamp or bundle_time, identity_id)
            obj.update({
                "name": name, "indicator_types": ["anomalous-activity"],
                "pattern": pattern, "pattern_type": "stix",
                "valid_from": _ts(d.timestamp or bundle_time),
                "description": f"Derived from DefenderForge rule {d.rule_id} "
                               f"({d.mitre_technique_id} {d.mitre_technique_name}).",
            })
            objects.append(obj)
            indicator_ids_by_key[key] = obj["id"]

    # SCOs + observed-data per detection.
    sco_ids: dict[str, str] = {}

    def sco(object_type: str, key: str, fields: dict) -> str:
        if key not in sco_ids:
            obj = {"type": object_type, "spec_version": "2.1",
                   "id": stix_id(object_type, key)}
            obj.update(fields)
            objects.append(obj)
            sco_ids[key] = obj["id"]
        return sco_ids[key]

    observed_ids: list[str] = []
    observed_by_detection: dict[int, str] = {}
    for index, d in enumerate(detections):
        refs = []
        if d.ip:
            refs.append(sco("ipv4-addr", f"ip:{d.ip}", {"value": d.ip}))
        if d.user:
            refs.append(sco("user-account", f"user:{d.user}",
                            {"account_login": d.user, "account_type": "windows-domain" if "\\" in d.user else "unix"}))
        if not refs:
            refs.append(sco("user-account", "user:unknown", {"account_login": "unknown"}))
        key = f"{d.rule_id}|{d.user}|{d.ip}|{_ts(d.timestamp)}|{index}"
        obj = _base("observed-data", key, d.timestamp or bundle_time, identity_id)
        obj.update({
            "first_observed": _ts(d.timestamp or bundle_time),
            "last_observed": _ts(d.timestamp or bundle_time),
            "number_observed": 1,
            "object_refs": refs,
            "labels": [f"rule:{d.rule_id}", f"severity:{d.severity}",
                       f"mitre:{d.mitre_technique_id}"],
        })
        objects.append(obj)
        observed_ids.append(obj["id"])
        observed_by_detection[id(d)] = obj["id"]
        # Relationship: observed-data related-to the matching indicator.
        ind_key = None
        evidence = d.evidence or {}
        if evidence.get("ioc_type") and evidence.get("ioc_value"):
            ind_key = f"{evidence['ioc_type']}:{evidence['ioc_value']}"
        elif d.ip:
            ind_key = f"ip:{d.ip}"
        elif d.user:
            ind_key = f"user:{d.user}"
        target = indicator_ids_by_key.get(ind_key or "")
        if target:
            rel = _base("relationship", f"{obj['id']}->{target}",
                        d.timestamp or bundle_time, identity_id)
            rel.update({"relationship_type": "related-to",
                        "source_ref": obj["id"], "target_ref": target,
                        "description": f"Detection {d.rule_id} observed this indicator."})
            objects.append(rel)

    # Reports: one per incident, else a single summary report.
    indicator_ids = list(indicator_ids_by_key.values())
    if incidents:
        for incident in incidents:
            refs = [observed_by_detection[id(d)] for d in incident.detections
                    if id(d) in observed_by_detection]
            obj = _base("report", f"incident:{incident.id}:{incident.title}",
                        incident.first_seen or bundle_time, identity_id)
            obj.update({
                "name": f"{incident.id}: {incident.title}",
                "description": f"Severity {incident.severity}; "
                               f"{len(incident.detections)} detection(s); "
                               f"rules {', '.join(incident.rule_ids)}.",
                "report_types": ["incident"],
                "published": _ts(incident.first_seen or bundle_time),
                "object_refs": refs + indicator_ids,
                "labels": [f"severity:{incident.severity}"],
            })
            objects.append(obj)
    elif detections:
        obj = _base("report", f"detections:{len(detections)}:{_ts(bundle_time)}",
                    bundle_time, identity_id)
        obj.update({
            "name": "DefenderForge detections",
            "description": f"{len(detections)} detection(s) exported from DefenderForge.",
            "report_types": ["threat-report"],
            "published": _ts(bundle_time),
            "object_refs": observed_ids + indicator_ids,
        })
        objects.append(obj)

    return {"type": "bundle",
            "id": stix_id("bundle", ",".join(sorted(o["id"] for o in objects))),
            "objects": objects}


_REQUIRED = {
    "identity": ("name", "identity_class"),
    "indicator": ("name", "pattern", "pattern_type", "valid_from"),
    "observed-data": ("first_observed", "last_observed", "number_observed", "object_refs"),
    "report": ("name", "published", "object_refs"),
    "relationship": ("relationship_type", "source_ref", "target_ref"),
    "ipv4-addr": ("value",),
    "user-account": ("account_login",),
}


def validate_bundle(bundle: dict) -> list[str]:
    """Structural STIX 2.1 checks; returns a list of problems ([] = valid)."""
    errors: list[str] = []
    if not isinstance(bundle, dict) or bundle.get("type") != "bundle":
        return ["top-level object is not a STIX bundle"]
    objects = bundle.get("objects")
    if not isinstance(objects, list) or not objects:
        return ["bundle has no objects list"]
    ids = set()
    for obj in objects:
        if not isinstance(obj, dict):
            errors.append("bundle object is not a dict")
            continue
        otype, oid = obj.get("type"), obj.get("id", "")
        if not otype or not str(oid).startswith(f"{otype}--"):
            errors.append(f"object id {oid!r} does not match type {otype!r}")
        else:
            try:
                uuid.UUID(str(oid).split("--", 1)[1])
            except ValueError:
                errors.append(f"object id {oid!r} has a non-UUID suffix")
        if oid in ids:
            errors.append(f"duplicate object id {oid}")
        ids.add(oid)
        if obj.get("spec_version") != "2.1":
            errors.append(f"{oid} spec_version is not 2.1")
        for field_name in _REQUIRED.get(otype, ()):
            if not obj.get(field_name):
                errors.append(f"{oid} missing required field {field_name}")
        if otype not in ("ipv4-addr", "user-account"):  # SCOs: no created/modified in 2.1
            for field_name in ("created", "modified"):
                if not obj.get(field_name):
                    errors.append(f"{oid} missing {field_name}")
    for obj in objects:
        for ref_field in ("source_ref", "target_ref", "created_by_ref"):
            ref = obj.get(ref_field)
            if ref and ref not in ids:
                errors.append(f"{obj.get('id')} {ref_field} {ref} not in bundle")
        for ref in obj.get("object_refs") or []:
            if ref not in ids:
                errors.append(f"{obj.get('id')} object_ref {ref} not in bundle")
    return errors


def bundle_to_json(bundle: dict, indent: int = 2) -> str:
    return json.dumps(bundle, indent=indent, ensure_ascii=False)


def write_bundle(bundle: dict, path: Union[str, Path]) -> Path:
    path = Path(path)
    path.write_text(bundle_to_json(bundle) + "\n", encoding="utf-8")
    return path
