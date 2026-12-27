# Scenario: MFA fatigue (push bombing) — defensive lab walkthrough

## Objective

Recognise and investigate an MFA-fatigue pattern in sign-in logs: many MFA
push challenges denied/timed out for one user in a short window, optionally
followed by an approval the user did not intend. You will generate
**synthetic** log data, run DefenderForge detections over it, and practise
the investigation and response — without sending a single real MFA push.

## MITRE ATT&CK

- **T1621** Multi-Factor Authentication Request Generation (Credential Access)
- Related: **T1078.004** Cloud Accounts, **T1110** Brute Force

## Prerequisites

- This repository checked out; Python 3.10+ for the DefenderForge CLI.
- Optional: a **lab** Microsoft Entra tenant with test users and a Sentinel
  workspace, if you want to replay the KQL. Not required — the synthetic
  path below is self-contained.
- Familiarity with `../detections/02-mfa-fatigue.kql` and
  `../sigma/azure_signin_mfa_fatigue.yml`.

> ⚠️ **Warnings.** Never trigger repeated MFA prompts against a real person
> or a production account — that is the attack itself. This walkthrough
> simulates the *logs* only. If you use a lab tenant, use test users you own,
> tell anyone else with access, and stop at log generation.

## Step-by-step simulation (synthetic logs)

1. **Understand the signal.** In Entra sign-in logs, MFA trouble shows up as
   result codes `50074` / `50076` (MFA required) and especially `500121`
   (MFA authentication failed, denied, or timed out). One or two is normal;
   five or more for one user in 30 minutes is the DefenderForge threshold.

2. **Generate a synthetic burst.** Create `mfa-fatigue-synthetic.json` with
   one normal morning sign-in for `alice@contoso.example`, then eight
   `500121` failures from a TEST-NET address (`198.51.100.23`, RFC 5737
   documentation range) inside 20 minutes, then one success from that same
   address — the "user finally tapped Approve" moment:

   ```python
   import json
   events = [{
       "id": "synthetic-mfa-0000", "createdDateTime": "2026-01-15T08:00:00Z",
       "userPrincipalName": "alice@contoso.example", "userDisplayName": "Alice",
       "ipAddress": "192.0.2.10", "appDisplayName": "Microsoft 365",
       "clientAppUsed": "Browser", "status": {"errorCode": 0, "failureReason": ""},
       "riskLevelAggregated": "none", "riskState": "none",
       "conditionalAccessStatus": "success",
       "location": {"city": "Casablanca", "countryOrRegion": "MA"},
   }]
   for i in range(8):
       events.append({
           "id": f"synthetic-mfa-{i+1:04d}",
           "createdDateTime": f"2026-01-15T23:{10+i*2:02d}:00Z",
           "userPrincipalName": "alice@contoso.example", "userDisplayName": "Alice",
           "ipAddress": "198.51.100.23", "appDisplayName": "Microsoft 365",
           "clientAppUsed": "Browser",
           "status": {"errorCode": 500121, "failureReason": "MFA denied or timed out"},
           "riskLevelAggregated": "medium", "riskState": "atRisk",
           "conditionalAccessStatus": "failure",
           "location": {"city": "Unknown", "countryOrRegion": "XX"},
       })
   events.append({**events[-1], "id": "synthetic-mfa-9999",
                  "createdDateTime": "2026-01-15T23:31:00Z",
                  "status": {"errorCode": 0, "failureReason": ""},
                  "riskLevelAggregated": "high", "conditionalAccessStatus": "success"})
   json.dump({"value": events}, open("mfa-fatigue-synthetic.json", "w"), indent=2)
   print("wrote", len(events), "synthetic events")
   ```

3. **Run DefenderForge over it:**

   ```bash
   python -m defenderforge analyze mfa-fatigue-synthetic.json --report json
   ```

4. **Read the equivalent detections.** Open
   `../detections/02-mfa-fatigue.kql` (threshold: ≥5 MFA failures / 30 min /
   user) and `../sigma/azure_signin_mfa_fatigue.yml` (same idea as a Sigma
   aggregation). If you have a lab Sentinel workspace, run the KQL against
   `SigninLogs` after ingesting synthetic data or during a controlled test
   with your own test user — and confirm the row shape matches.

5. **Vary the scenario.** Lower the burst to 3 failures (below threshold —
   no alert; is that the right trade-off for your population?). Then remove
   the final success: the alert still fires, but priority drops. This is how
   you learn threshold tuning without touching a real tenant.

## Expected detections

| Detection | Fires? | Why |
|---|---|---|
| KQL 02 MFA fatigue / Sigma MFA fatigue | ✅ Yes | 8 × `500121` for one user in ~16 minutes (≥5 / 30 min) |
| KQL 12 risky sign-in success / Sigma risky sign-in | ✅ Yes | Final success is `riskLevelAggregated = high` |
| KQL 11 brute-force success after failures | ⚠️ Maybe | Depends on failure count vs its threshold (10); here 8 MFA failures — a good tuning discussion |
| KQL 01 impossible travel | ⚠️ Maybe | Casablanca morning vs unknown-location night success; depends on geo data quality |

## Investigation steps

1. Confirm with the user (out of band): "Did you approve an MFA prompt around
   23:31? Were you expecting one?" A "no" plus a success = treat as compromise.
2. Check the success: source IP/ASN, device compliance, Conditional Access
   result, session ID, and what the session did next (mailbox rules, new
   MFA method registered, role changes — see KQL 05/10).
3. Look sideways: same source IP against other users (spray + fatigue combo),
   same user targeted on earlier nights.
4. Check authentication methods: was a new authenticator/phone added shortly
   after the success? That is persistence.

## Response / containment

- Revoke the user's sessions / refresh tokens and force a password change.
- Require re-registration of MFA if a new method appeared; remove attacker-
  added methods.
- Block or step up the source IP/ASN via Conditional Access if it is not a
  known egress.
- Turn on number matching / additional context in Microsoft Authenticator,
  and consider phishing-resistant MFA (passkeys/FIDO2) for privileged users.
- Hunt for post-compromise activity before closing the incident.

## Lessons

- MFA fatigue works on human tiredness, not cryptography — number matching
  and user education ("deny and report unexpected prompts") matter as much
  as the detection.
- The burst alone is a warning; burst **+ success from a new IP** is an
  incident. Correlate, don't just count.
- Thresholds are population-specific: 5/30 min is a starting point, not truth.
