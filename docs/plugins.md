# DefenderForge detection plugins

Plugins add custom detection rules without touching the core package.
They are plain Python files loaded from a directory you choose:

```bash
python -m defenderforge analyze examples/signins_synthetic.json --plugins plugins/
```

> Only load plugin directories you trust: a plugin is local Python code
> and runs with your privileges. Bundled demo data is synthetic.

## Plugin contract

Each `.py` file in the directory (files starting with `_` are skipped)
must define either:

- `register()` returning a rule callable, a rule dict, or a list of
  those, or
- a module-level `RULE` dict.

A rule dict looks like:

```python
{"rule_id": "my-rule", "name": "my_rule", "detect": detect}
```

(`func` or `rule` are accepted instead of `detect`.)

A rule callable receives the parsed sign-in events —
`detect(events)` or `detect(events, config)` — and returns a list of
`defenderforge.models.Detection` objects with a MITRE ATT&CK mapping:

```python
from defenderforge.models import Detection

def detect(events):
    return [
        Detection(
            rule_id="my-rule", title="...", severity="high",
            mitre_tactic="TA0001 Initial Access",
            mitre_technique_id="T1078",
            mitre_technique_name="Valid Accounts",
            user=e.user, ip=e.ip_address, timestamp=e.created_at,
            evidence={"event_id": e.id}, description="...",
        )
        for e in events if e.is_success  # your condition here
    ]

def register():
    return {"rule_id": "my-rule", "detect": detect}
```

`SignInEvent` fields include `user_principal_name`, `ip_address`,
`created_at` (UTC), `error_code`, `is_success` / `is_failure`,
`client_app`, `app_display_name`, `risk_level`, `session_id` and the
original record in `raw`.

## Error isolation

A plugin that fails to import, register, or run — or that returns
something other than `Detection` objects — is reported by name in the
CLI output and skipped. It never crashes the analysis and never hides
core or other plugin detections.

## Example

`plugins/example_off_hours_admin.py` flags successful sign-ins by
admin-like accounts (`admin` in the UPN or an admin role in the raw
event) between 22:00 and 06:00 UTC, as rule
`plugin-off-hours-admin` (T1078 Valid Accounts).
