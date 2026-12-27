# Scenario: Stolen-token replay — defensive lab walkthrough

## Objective

Understand why stolen session/token replay is hard to detect from sign-in
logs alone, and practise investigating its *indicators*: a successful
sign-in/session appearing from a new IP, device, or country with no matching
fresh MFA, often flagged by ID Protection risk detail. You will model the
pattern with **synthetic** log data only.

## MITRE ATT&CK

- **T1550.001** Use Alternate Authentication Material: Application Access
  Token (Defense Evasion, Lateral Movement)
- Related: **T1528** Steal Application Access Token, **T1078.004** Cloud
  Accounts, **T1621** MFA Request Generation (often the preceding step)

## Prerequisites

- This repository checked out; Python 3.10+ for the DefenderForge CLI.
- Optional: a **lab** Entra tenant / Sentinel workspace. Not required.
- Familiarity with `../sigma/azure_signin_token_replay_indicator.yml`,
  `../detections/01-impossible-travel.kql`, and
  `../detections/12-risky-signin-success.kql`.

> ⚠️ **Warnings.** Never steal, extract, or replay a real token. This
> walkthrough contains **no instructions for stealing, extracting, or
> replaying real tokens**, and you must not attempt that
> against any real account or tenant. Token theft tooling against systems
> you do not own is unauthorised access. Here we only fabricate log lines
> that *resemble* what replay looks like to a defender, using invented users
> and TEST-NET addresses.

## Step-by-step simulation (synthetic logs)

1. **Understand the signal — and its weakness.** A replayed token often
   produces *no new password/MFA event at all*: the session simply continues
   from somewhere else. Sign-in logs may show a non-interactive success, a
   risk detail mentioning token anomalies, or nothing obvious. That is why
   the DefenderForge Sigma rule is labelled an **indicator**, and why
   corroboration (session ID, device, IP/ASN, user confirmation) is mandatory.

2. **Generate a synthetic pattern.** Alice signs in normally in Casablanca in
   the morning (session `sess-synthetic-alice-1`). Two hours later the same
   session appears from a distant TEST-NET address with a token-related risk
   detail and high aggregated risk — physically implausible travel:

   ```python
   import json
   base = {
       "userPrincipalName": "alice@contoso.example", "userDisplayName": "Alice",
       "appDisplayName": "Microsoft 365", "clientAppUsed": "Browser",
       "conditionalAccessStatus": "success",
       "status": {"errorCode": 0, "failureReason": ""},
   }
   events = [
       {**base, "id": "synthetic-token-0001",
        "createdDateTime": "2026-01-15T08:00:00Z", "ipAddress": "192.0.2.10",
        "sessionId": "sess-synthetic-alice-1",
        "riskLevelAggregated": "none", "riskState": "none", "riskDetail": "none",
        "location": {"city": "Casablanca", "countryOrRegion": "MA",
                     "geoCoordinates": {"latitude": 33.5731, "longitude": -7.5898}}},
       {**base, "id": "synthetic-token-0002",
        "createdDateTime": "2026-01-15T10:05:00Z", "ipAddress": "198.51.100.99",
        "sessionId": "sess-synthetic-alice-1",
        "riskLevelAggregated": "high", "riskState": "atRisk",
        "riskDetail": "tokenIssuerAnomaly (synthetic example value)",
        "location": {"city": "Unknown", "countryOrRegion": "XX",
                     "geoCoordinates": {"latitude": 55.7558, "longitude": 37.6173}}},
   ]
   json.dump({"value": events}, open("token-replay-synthetic.json", "w"), indent=2)
   print("wrote", len(events), "synthetic events")
   ```

   The `riskDetail` value above is an invented example to exercise the
   Sigma `contains: token` match — check the real values your tenant emits
   before relying on that rule.

3. **Run DefenderForge over it:**

   ```bash
   python -m defenderforge analyze token-replay-synthetic.json --report json
   ```

4. **Read the equivalent detections.** Sigma token-replay indicator (risk
   detail mentions token + success), KQL 12 risky sign-in success, and KQL 01
   impossible travel (Casablanca → far-away coordinates in ~2 hours). Note
   which of these need Entra ID P2 risk fields and which work on raw
   time/location alone.

5. **Vary the scenario.** Remove the risk fields entirely (simulating no P2
   licence): only impossible travel remains. Then move the second event to
   a nearby city: even that goes quiet. This is the honest detection gap —
   write down which compensating controls (below) would still catch or
   prevent it.

## Expected detections

| Detection | Fires? | Why |
|---|---|---|
| Sigma token-replay indicator | ✅ Yes (synthetic) | Success with token-related `riskDetail`; real-world value depends on tenant risk signals |
| KQL 12 risky sign-in success / Sigma risky sign-in | ✅ Yes | Second success is `riskLevelAggregated = high` (needs P2 risk data) |
| KQL 01 impossible travel | ✅ Yes | Same user/session, implausible distance in ~2 hours |
| KQL 02 MFA fatigue / KQL 03 spray | ❌ No | No MFA burst, no password failures — replay skips both |

## Investigation steps

1. Ask the user: travel, VPN, new device? Confirm out of band before
   declaring compromise — and before dismissing it.
2. Trace the session: same session ID from two networks? Device ID/compliance
   change mid-session? User-agent change?
3. Review what the session touched: mailbox rules/forwarding, file downloads,
   new MFA methods, app consents, role changes (KQL 05/10).
4. Find the entry point: preceding MFA fatigue, phishing, or risky sign-in
   for the same user in prior days. Replay is usually step two, not step one.

## Response / containment

- Revoke sessions / refresh tokens for the user (this is the key action —
  a password change alone may not kill a stolen session token immediately).
- Force password change and re-verify MFA methods; remove anything added
  during the suspicious window.
- Require compliant/hybrid-joined device or phishing-resistant MFA via
  Conditional Access for sensitive apps; shorten session lifetimes for
  high-risk users (sign-in frequency / Continuous Access Evaluation where
  available).
- Block the source ASN/IP if it has no legitimate use; hunt other users
  with sessions from the same source.

## Lessons

- Token replay bypasses password *and* MFA checks — controls must bind
  sessions to device/network context, not just authenticate once.
- Detection is probabilistic: risk signals + impossible travel + session
  anomalies together, never one field alone. Label indicators as indicators.
- Revoking sessions is the containment that matches the technique; resetting
  the password and stopping there leaves the stolen token alive.
