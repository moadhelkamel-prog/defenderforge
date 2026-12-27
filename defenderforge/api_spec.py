"""OpenAPI 3.0 description of the DefenderForge dashboard API.

Single source of truth: ``docs/openapi.json`` is generated from
:func:`openapi_document`, and the dashboard ``/api/docs`` page renders
:data:`ENDPOINTS` -- so the spec, the docs page and the tests cannot
drift apart silently.
"""
from __future__ import annotations

# (method, path, summary, query parameters)
ENDPOINTS = [
    ("GET", "/", "Dashboard HTML (EN/FR via ?lang=fr|en)",
     [("lang", "UI language: en (default) or fr")]),
    ("GET", "/api/stats", "Aggregate event/detection statistics as JSON", []),
    ("GET", "/api/detections", "Detections as JSON, optionally filtered",
     [("severity", "critical|high|medium|low"), ("rule_id", "exact rule id")]),
    ("GET", "/api/incidents", "Detections grouped into incidents as JSON",
     [("window_minutes", "grouping window (default 60)")]),
    ("GET", "/api/docs", "This endpoint list as HTML (no CDN)", []),
    ("GET", "/api/openapi.json", "OpenAPI 3.0 document as JSON", []),
    ("GET", "/health", "Liveness probe", []),
]


def openapi_document() -> dict:
    paths: dict = {}
    for method, path, summary, params in ENDPOINTS:
        operation = {
            "summary": summary,
            "responses": {
                "200": {"description": "OK",
                        "content": {"application/json": {"schema": {"type": "object"}}
                                    if path.startswith("/api") or path == "/health"
                                    else {"text/html": {"schema": {"type": "string"}}}}},
                "404": {"description": "Not found"},
            },
        }
        if params:
            operation["parameters"] = [
                {"name": name, "in": "query", "required": False,
                 "description": description, "schema": {"type": "string"}}
                for name, description in params
            ]
        paths.setdefault(path, {})[method.lower()] = operation
    # Richer schemas for the two main JSON resources.
    paths["/api/detections"]["get"]["responses"]["200"]["content"] = {
        "application/json": {"schema": {"type": "array",
                                        "items": {"$ref": "#/components/schemas/Detection"}}}}
    paths["/api/incidents"]["get"]["responses"]["200"]["content"] = {
        "application/json": {"schema": {"type": "array",
                                        "items": {"$ref": "#/components/schemas/Incident"}}}}
    return {
        "openapi": "3.0.3",
        "info": {
            "title": "DefenderForge Dashboard API",
            "version": "1.0.0",
            "description": "Stdlib-only dashboard over Entra ID sign-in detections. "
                           "Bundled demo data is synthetic (@contoso.example, RFC 5737 IPs).",
        },
        "paths": paths,
        "components": {
            "schemas": {
                "Detection": {
                    "type": "object",
                    "properties": {
                        "rule_id": {"type": "string"},
                        "title": {"type": "string"},
                        "severity": {"type": "string",
                                     "enum": ["critical", "high", "medium", "low"]},
                        "mitre_tactic": {"type": "string"},
                        "mitre_technique_id": {"type": "string"},
                        "mitre_technique_name": {"type": "string"},
                        "user": {"type": "string"},
                        "ip": {"type": "string"},
                        "timestamp": {"type": "string", "nullable": True},
                        "evidence": {"type": "object"},
                        "description": {"type": "string"},
                    },
                    "required": ["rule_id", "title", "severity", "mitre_technique_id"],
                },
                "Incident": {
                    "type": "object",
                    "properties": {
                        "id": {"type": "string"},
                        "title": {"type": "string"},
                        "severity": {"type": "string",
                                     "enum": ["critical", "high", "medium", "low"]},
                        "users": {"type": "array", "items": {"type": "string"}},
                        "ips": {"type": "array", "items": {"type": "string"}},
                        "rule_ids": {"type": "array", "items": {"type": "string"}},
                        "detection_count": {"type": "integer"},
                        "first_seen": {"type": "string", "nullable": True},
                        "last_seen": {"type": "string", "nullable": True},
                        "timeline": {"type": "array", "items": {"type": "object"}},
                    },
                    "required": ["id", "severity", "detection_count"],
                },
            }
        },
    }
