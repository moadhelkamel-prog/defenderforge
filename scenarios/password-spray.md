# Scenario: Password spray — defensive lab walkthrough

## Objective

Recognise and investigate a password-spray pattern in sign-in logs: one
source IP failing authentication against **many** users with only a few
attempts per user, staying under per-account lockout thresholds. You will
generate **synthetic** log data, run DefenderForge detections over it, and
practise triage — without attempting a single real password.

## MITRE ATT&CK

- **T1110.003** Brute Force: Password Spraying (Credential Access)
- Related: **T1110.001** Password Guessing, **T1078.004** Cloud Accounts

## Prerequisites

- This repository checked out; Python 3.10+ for the DefenderForge CLI.
- Optional: a **lab** Entra tenant / Sentinel workspace for the KQL. Not
  required — the synthetic path is self-contained.
- Familiarity with `../detections/03-password-spray.kql` and
  `../sigma/azure_signin_password_spray.yml`.

> ⚠️ **Warnings.** Never spray passwords at a real tenant — not your
> employer's, not your school's, not anyone's. Account lockout, legal, and
> disciplinary consequences aside, it is simply an attack. This walkthrough
> simulates the *logs* only, with invented users on `contoso.example` and
> TEST-NET IP addresses.

## Step-by-step simulation (synthetic logs)

1. **Understand the signal.** Spray failures are mostly result code `50126`
   (invalid username or password), sometimes `50053` (account locked). The
   shape matters more than the count: many distinct users, ≤3 attempts each,
   one source IP, often legacy protocols (IMAP/POP3/SMTP AUTH) because they
   historically bypassed MFA.

2. **Generate a synthetic spray.** 15 invented users, 2 failures each, one
   source IP (`198.51.100.77`), inside one hour — plus one success at the end
   for `user07`, the account whose password was weak:

   ```python
   import json
   events = []
   for u in range(1, 16):
       for attempt in range(2):
           events.append({
               "id": f"synthetic-spray-{u:02d}-{attempt}",
               "createdDateTime": f"2026-01-15T02:{(u*2+attempt) % 60:02d}:00Z",
               "userPrincipalName": f"user{u:02d}@contoso.example",
               "userDisplayName": f"User {u:02d}",
               "ipAddress": "198.51.100.77", "appDisplayName": "Office 365 Exchange Online",
               "clientAppUsed": "IMAP4",
               "status": {"errorCode": 50126, "failureReason": "Invalid username or password"},
               "riskLevelAggregated": "medium", "riskState": "atRisk",
               "conditionalAccessStatus": "notApplied",
               "location": {"city": "Unknown", "countryOrRegion": "XX"},
           })
   events.append({**events[12], "id": "synthetic-spray-success",
                  "createdDateTime": "2026-01-15T02:58:00Z",
                  "status": {"errorCode": 0, "failureReason": ""},
                  "riskLevelAggregated": "high"})
   json.dump({"value": events}, open("password-spray-synthetic.json", "w"), indent=2)
   print("wrote", len(events), "synthetic events")
   ```

3. **Run DefenderForge over it:**

   ```bash
   python -m defenderforge analyze password-spray-synthetic.json --report json
   ```

4. **Read the equivalent detections.** `../detections/03-password-spray.kql`
   requires ≥10 distinct users per IP per hour with ≤3 attempts per user;
   the Sigma version aggregates distinct users by IP. Note how a per-user
   brute-force rule (KQL 11 / Sigma brute force, ≥10 failures for *one* user)
   would **miss** this entirely — that is the point of spraying.

5. **Vary the scenario.** Spread the same failures over 6 source IPs (a
   distributed spray) and watch the single-IP rule go quiet. Then switch
   `clientAppUsed` to `Browser`: same spray, different protocol — which
   other detection changes? (Legacy-auth stops firing; spray still should.)

## Expected detections

| Detection | Fires? | Why |
|---|---|---|
| KQL 03 password spray / Sigma password spray | ✅ Yes | 15 distinct users, 2 attempts each, one IP, one hour |
| KQL 04 legacy authentication / Sigma legacy auth | ✅ Yes (on success) | Successful sign-in via `IMAP4` |
| KQL 12 risky sign-in success | ✅ Yes | The one success is high risk |
| KQL 11 brute-force success after failures | ❌ No | Only 2 failures for the successful user — spray evades per-user thresholds |
| KQL 02 MFA fatigue | ❌ No | No MFA result codes; legacy protocol never reached MFA |

## Investigation steps

1. Scope the source: all users targeted from that IP/ASN, any successes,
   time range, protocols used. One success means at least one weak password.
2. Check the successful account end-to-end: sessions, mailbox rules,
   forwarding, new MFA methods, role assignments (KQL 05).
3. Look for password-spray siblings: other IPs with the same user list or
   timing (distributed spray), and the same IP in earlier weeks (low-and-slow).
4. Identify why it worked: legacy auth allowed? No MFA? Password in a breach
   corpus? Smart lockout configured?

## Response / containment

- Force password change + revoke sessions for any account with a success;
  consider targeted resets for accounts that were sprayed heavily.
- Block legacy authentication with Conditional Access (or scope it to the
  few service accounts that truly need it).
- Enable Entra password protection (banned-password list) and smart lockout;
  enforce MFA, ideally phishing-resistant for admins.
- Block/step-up the source ASN if it has no legitimate business use.
- Hunt for follow-on activity from the compromised account before closing.

## Lessons

- Per-account lockout does not stop spraying; detection must aggregate by
  **source**, not just by user.
- Legacy protocols turn a spray success into full mailbox access without
  MFA. Removing legacy auth is one of the highest-value identity controls.
- "Only 2 failures per user" looks benign in a per-user view and is an
  incident in a per-IP view. Always pivot both ways.
