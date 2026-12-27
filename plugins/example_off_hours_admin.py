"""Example DefenderForge plugin: off-hours admin sign-in.

Flags successful sign-ins by admin-like accounts (``admin`` in the UPN
or an admin role in the raw event) between 22:00 and 06:00 UTC.
Copy this file as a starting point for your own rule; see
docs/plugins.md. Demo users are synthetic (@contoso.example).
"""
from defenderforge.models import Detection

RULE_ID = "plugin-off-hours-admin"
OFF_HOURS = set(range(22, 24)) | set(range(0, 6))


def _is_admin(event) -> bool:
    if "admin" in (event.user_principal_name or "").lower():
        return True
    raw = event.raw or {}
    roles = raw.get("roles") or raw.get("assignedRoles") or []
    if isinstance(roles, str):
        roles = [roles]
    return any("admin" in str(role).lower() for role in roles if role)


def detect(events):
    detections = []
    for event in events:
        if not event.is_success or event.created_at is None:
            continue
        if event.created_at.hour not in OFF_HOURS or not _is_admin(event):
            continue
        detections.append(Detection(
            rule_id=RULE_ID,
            title="Off-hours admin sign-in (plugin)",
            severity="high",
            mitre_tactic="TA0001 Initial Access",
            mitre_technique_id="T1078",
            mitre_technique_name="Valid Accounts",
            user=event.user,
            ip=event.ip_address,
            timestamp=event.created_at,
            evidence={"hour_utc": event.created_at.hour, "event_id": event.id,
                      "app": event.app_display_name},
            description=(
                f"Admin account {event.user} signed in successfully at "
                f"{event.created_at.strftime('%H:%M')} UTC, outside 06:00-22:00."
            ),
        ))
    return detections


def register():
    return {"rule_id": RULE_ID, "name": "example_off_hours_admin", "detect": detect}
