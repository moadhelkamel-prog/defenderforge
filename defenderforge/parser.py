"""Parser for Microsoft Entra ID sign-in logs (JSON export shape).

Accepts either a bare JSON list of sign-in objects or the Microsoft
Graph envelope ``{"value": [...]}``. Every field is optional: missing or
malformed values degrade to empty/None instead of raising, because real
exports vary by tenant, licence and client.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Union

from .models import SignInEvent


def parse_timestamp(value: Any):
    """Parse an ISO-8601 timestamp (``Z`` suffix supported) or return None."""
    if not value or not isinstance(value, str):
        return None
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _as_float(value: Any):
    try:
        return float(value) if value is not None else None
    except (TypeError, ValueError):
        return None


def _as_int(value: Any):
    if isinstance(value, bool):  # bool is an int subclass; never an error code
        return None
    try:
        return int(value) if value is not None else None
    except (TypeError, ValueError):
        return None


def _as_coord(value: Any, lo: float, hi: float):
    v = _as_float(value)
    return v if v is not None and lo <= v <= hi else None


def parse_event(obj: Any) -> SignInEvent:
    """Parse one sign-in object; non-dict input yields an empty event."""
    if not isinstance(obj, dict):
        return SignInEvent(raw={})
    location = obj.get("location") if isinstance(obj.get("location"), dict) else {}
    geo = location.get("geoCoordinates") if isinstance(location.get("geoCoordinates"), dict) else {}
    status = obj.get("status") if isinstance(obj.get("status"), dict) else {}
    details = obj.get("authenticationDetails")
    if not isinstance(details, list):
        details = [details] if isinstance(details, dict) else []
    return SignInEvent(
        id=str(obj.get("id") or ""),
        created_at=parse_timestamp(obj.get("createdDateTime")),
        user_principal_name=str(obj.get("userPrincipalName") or ""),
        user_display_name=str(obj.get("userDisplayName") or ""),
        ip_address=str(obj.get("ipAddress") or "").strip(),
        city=str(location.get("city") or ""),
        country=str(location.get("countryOrRegion") or ""),
        latitude=_as_coord(geo.get("latitude"), -90.0, 90.0),
        longitude=_as_coord(geo.get("longitude"), -180.0, 180.0),
        error_code=_as_int(status.get("errorCode")),
        failure_reason=str(status.get("failureReason") or ""),
        client_app=str(obj.get("clientAppUsed") or ""),
        authentication_requirement=str(obj.get("authenticationRequirement") or ""),
        risk_level=str(obj.get("riskLevelAggregated") or obj.get("riskLevelDuringSignIn") or ""),
        risk_state=str(obj.get("riskState") or ""),
        conditional_access_status=str(obj.get("conditionalAccessStatus") or ""),
        session_id=str(obj.get("sessionId") or obj.get("tokenId") or ""),
        app_display_name=str(obj.get("appDisplayName") or ""),
        mfa_detail=obj.get("mfaDetail"),
        authentication_details=details,
        raw=obj,
    )


def extract_records(data: Any) -> list:
    """Return the record list from a list or a Graph ``{"value": [...]}``."""
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        value = data.get("value")
        if isinstance(value, list):
            return value
        # A single sign-in object.
        if "userPrincipalName" in data or "createdDateTime" in data:
            return [data]
    return []


def parse_signins(data: Any) -> list[SignInEvent]:
    """Parse already-decoded JSON data into SignInEvent objects, time-sorted."""
    events = [parse_event(r) for r in extract_records(data)]
    events.sort(key=lambda e: (e.created_at is None, e.created_at))
    return events


def parse_json_text(text: str) -> list[SignInEvent]:
    return parse_signins(json.loads(text))


def parse_file(path: Union[str, Path]) -> list[SignInEvent]:
    """Read and parse a sign-in JSON file."""
    return parse_json_text(Path(path).read_text(encoding="utf-8"))


def events_to_raw(events: Iterable[SignInEvent]) -> list[dict]:
    return [e.raw for e in events]
