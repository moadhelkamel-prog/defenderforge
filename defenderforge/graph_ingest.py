"""Read-only Microsoft Graph sign-in ingestion (client-tenant ready design).

Fetches Entra ID sign-in logs from Microsoft Graph
(``GET /v1.0/auditLogs/signIns``) with an app-only OAuth2 client-credentials
token, then hands records to the existing parser/detection engine.

Honest status: implemented and unit-tested with a mocked transport; NOT
yet run against a real tenant (no tenant/credentials in this lab). Before
client use, validate in a test tenant — see docs/deployment-runbook.md.

Security rules enforced here:
- Credentials come ONLY from environment variables, never from code,
  files in the repo, or CLI arguments (visible in process lists).
- Read-only Graph permission required: ``AuditLog.Read.All`` (application)
  plus Entra ID P1/P2 licensing for sign-in log retention/API access.
- The access token is never logged or returned to callers.
- HTTPS only; pagination via ``@odata.nextLink`` with a hard page cap.
"""
from __future__ import annotations

import json
import os
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Callable, Optional

GRAPH_BASE = "https://graph.microsoft.com/v1.0"
TOKEN_URL = "https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token"
REQUIRED_ENV = ("DEFENDERFORGE_TENANT_ID", "DEFENDERFORGE_CLIENT_ID",
                "DEFENDERFORGE_CLIENT_SECRET")


class GraphIngestError(RuntimeError):
    """Raised for configuration or Graph API failures (no secrets inside)."""


@dataclass
class GraphConfig:
    tenant_id: str
    client_id: str
    client_secret: str

    @classmethod
    def from_env(cls, env: Optional[dict] = None) -> "GraphConfig":
        env = os.environ if env is None else env
        missing = [k for k in REQUIRED_ENV if not env.get(k)]
        if missing:
            raise GraphIngestError(
                "Missing environment variables: " + ", ".join(missing)
                + " (set them in the deployment secret store, never in code)")
        return cls(env[REQUIRED_ENV[0]], env[REQUIRED_ENV[1]], env[REQUIRED_ENV[2]])


_ALLOWED_HOSTS = {"graph.microsoft.com", "login.microsoftonline.com"}


def _validate_url(url: str) -> None:
    """HTTPS + Microsoft host allowlist before any urlopen (Bandit B310)."""
    parts = urllib.parse.urlparse(url)
    if parts.scheme != "https" or parts.hostname not in _ALLOWED_HOSTS:
        raise GraphIngestError(f"Refusing non-Microsoft HTTPS URL: {url[:60]}")


def _http_post_form(url: str, form: dict) -> dict:
    _validate_url(url)
    data = urllib.parse.urlencode(form).encode()
    req = urllib.request.Request(url, data=data, method="POST",
                                 headers={"Content-Type": "application/x-www-form-urlencoded"})
    with urllib.request.urlopen(req, timeout=30) as resp:  # nosec B310 - validated above
        return json.loads(resp.read().decode("utf-8"))


def _http_get_json(url: str, token: str) -> dict:
    _validate_url(url)
    if urllib.parse.urlparse(url).hostname != "graph.microsoft.com":
        raise GraphIngestError(f"Refusing non-Graph URL: {url[:60]}")
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}",
                                                "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as resp:  # nosec B310 - validated above
        return json.loads(resp.read().decode("utf-8"))


def fetch_token(config: GraphConfig,
                post_form: Callable = _http_post_form) -> str:
    """Client-credentials token. Returned token must never be logged."""
    url = TOKEN_URL.format(tenant=urllib.parse.quote(config.tenant_id))
    try:
        payload = post_form(url, {
            "client_id": config.client_id,
            "client_secret": config.client_secret,
            "scope": "https://graph.microsoft.com/.default",
            "grant_type": "client_credentials",
        })
    except Exception as exc:  # network/HTTP errors: no secret in message
        raise GraphIngestError(f"Token request failed: {type(exc).__name__}") from None
    token = payload.get("access_token")
    if not token:
        raise GraphIngestError("Token response contained no access_token "
                               f"(error: {payload.get('error', 'unknown')})")
    return token


def fetch_signins(config: GraphConfig, since_iso: Optional[str] = None,
                  max_pages: int = 20,
                  post_form: Callable = _http_post_form,
                  get_json: Callable = _http_get_json) -> list[dict]:
    """Fetch sign-in records (raw Graph dicts), following pagination.

    ``since_iso`` filters ``createdDateTime ge <value>`` server-side.
    Hard ``max_pages`` cap prevents runaway ingestion/cost surprises.
    """
    if max_pages < 1:
        raise GraphIngestError("max_pages must be >= 1")
    token = fetch_token(config, post_form=post_form)
    url = f"{GRAPH_BASE}/auditLogs/signIns?$top=999"
    if since_iso:
        url += "&$filter=" + urllib.parse.quote(f"createdDateTime ge {since_iso}")
    records: list[dict] = []
    pages = 0
    while url and pages < max_pages:
        payload = get_json(url, token)
        value = payload.get("value")
        if not isinstance(value, list):
            raise GraphIngestError("Graph response missing 'value' list "
                                   f"(error: {payload.get('error', {}).get('code', 'unknown')})")
        records.extend(r for r in value if isinstance(r, dict))
        url = payload.get("@odata.nextLink")
        pages += 1
    return records
