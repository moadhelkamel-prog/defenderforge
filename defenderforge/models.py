"""Core data models for DefenderForge.

These dataclasses mirror the subset of Microsoft Entra ID sign-in log
fields that DefenderForge analyses. They are plain data containers with
no I/O, so detections stay easy to unit-test.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Optional


@dataclass
class SignInEvent:
    """One Entra ID sign-in event (parsed, tolerant of missing fields)."""

    id: str = ""
    created_at: Optional[datetime] = None
    user_principal_name: str = ""
    user_display_name: str = ""
    ip_address: str = ""
    city: str = ""
    country: str = ""
    latitude: Optional[float] = None
    longitude: Optional[float] = None
    error_code: Optional[int] = None
    failure_reason: str = ""
    client_app: str = ""
    authentication_requirement: str = ""
    risk_level: str = ""
    risk_state: str = ""
    conditional_access_status: str = ""
    # Synthetic correlation field: real Entra exports do not always carry a
    # stable session/token id, so DefenderForge accepts ``sessionId`` /
    # ``tokenId`` when present (see examples/README.md).
    session_id: str = ""
    app_display_name: str = ""
    mfa_detail: Any = None
    authentication_details: list = field(default_factory=list)
    raw: dict = field(default_factory=dict)

    @property
    def user(self) -> str:
        return self.user_principal_name or self.user_display_name or "unknown"

    @property
    def is_success(self) -> bool:
        return self.error_code == 0

    @property
    def is_failure(self) -> bool:
        return self.error_code is not None and self.error_code != 0

    @property
    def has_location(self) -> bool:
        return self.latitude is not None and self.longitude is not None

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "createdDateTime": self.created_at.isoformat() if self.created_at else None,
            "userPrincipalName": self.user_principal_name,
            "userDisplayName": self.user_display_name,
            "ipAddress": self.ip_address,
            "city": self.city,
            "countryOrRegion": self.country,
            "latitude": self.latitude,
            "longitude": self.longitude,
            "errorCode": self.error_code,
            "failureReason": self.failure_reason,
            "clientAppUsed": self.client_app,
            "authenticationRequirement": self.authentication_requirement,
            "riskLevelAggregated": self.risk_level,
            "riskState": self.risk_state,
            "conditionalAccessStatus": self.conditional_access_status,
            "sessionId": self.session_id,
            "appDisplayName": self.app_display_name,
            "isSuccess": self.is_success,
        }


@dataclass
class Detection:
    """A single detection finding produced by a rule in detections.py."""

    rule_id: str
    title: str
    severity: str  # critical | high | medium | low
    mitre_tactic: str
    mitre_technique_id: str
    mitre_technique_name: str
    user: str = ""
    ip: str = ""
    timestamp: Optional[datetime] = None
    evidence: dict = field(default_factory=dict)
    description: str = ""

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "mitre_tactic": self.mitre_tactic,
            "mitre_technique_id": self.mitre_technique_id,
            "mitre_technique_name": self.mitre_technique_name,
            "user": self.user,
            "ip": self.ip,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "evidence": self.evidence,
            "description": self.description,
        }
