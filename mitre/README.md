# MITRE ATT&CK Navigator layer (lab)

`defenderforge-layer.json` maps DefenderForge's identity detections
(KQL in `../detections/`, Sigma in `../sigma/`) onto the MITRE ATT&CK
**Enterprise** matrix. It is a learning/portfolio coverage map: nothing was
deployed to a real tenant, and a coloured cell means "a lab detection exists
for this technique", not "this technique is reliably detected in production".

## Score legend

| Score | Colour | Meaning |
|------:|--------|---------|
| 3 | red | Dedicated detection **and** a Sigma mirror |
| 2 | orange | Dedicated detection |
| 1 | yellow | Indirect / indicator coverage only (triage signal, not proof) |

Each technique cell carries a comment naming the DefenderForge detection(s)
that justify the score.

## Load it in ATT&CK Navigator

1. Open the public Navigator: <https://mitre-attack.github.io/attack-navigator/>
   (or your own self-hosted Navigator instance).
2. Choose **Open Existing Layer → Upload from local**.
3. Select `defenderforge-layer.json` from this folder.
4. The Enterprise matrix opens with the DefenderForge techniques coloured.
   Click any coloured cell to read which detection covers it.

Alternatively, in a self-hosted Navigator you can commit the JSON file next
to your other layers and reference it from the Navigator config.

## Covered techniques (summary)

- **Initial Access / Persistence / Defense Evasion:** T1078 Valid Accounts,
  T1078.004 Cloud Accounts (impossible travel, legacy auth, risky sign-in)
- **Credential Access:** T1621 MFA Request Generation (MFA fatigue),
  T1110 Brute Force, T1110.001 Password Guessing, T1110.003 Password
  Spraying, T1528 Steal Application Access Token (indirect)
- **Defense Evasion / Lateral Movement:** T1550.001 Application Access Token
  (token-replay indicator), T1562.001 Impair Defenses: Disable or Modify
  Tools (Conditional Access change), T1562.004 Disable or Modify System
  Firewall (NSG change)
- **Persistence / Privilege Escalation:** T1098 Account Manipulation,
  T1098.003 Add Office 365 Global Administrator (sensitive role assignment)
- **Collection:** T1530 Data from Cloud Storage Object (public storage)
- **Execution:** T1059 Command and Scripting Interpreter (VM script extension)

## Honest limits

- Coverage is identity-centric by design; endpoint, network, and most
  post-compromise techniques are out of scope for this lab.
- Scores are self-assessed by the author, not validated by an Atomic Red
  Team / adversary-emulation run against a live tenant.
- Layer format: ATT&CK Navigator layer 4.5, ATT&CK content 16.1,
  domain `enterprise-attack`. If Navigator warns about a version mismatch,
  let it upgrade the layer — technique IDs are stable.
