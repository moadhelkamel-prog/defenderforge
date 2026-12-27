# DefenderForge scenarios — defensive lab walkthroughs

Three hands-on, **defensive** walkthroughs that teach identity-attack
detection using synthetic log data only. No real tenant, account, password,
MFA prompt, or token is ever touched: each scenario fabricates Entra-style
sign-in events for invented users (`contoso.example`) from TEST-NET
documentation IP ranges, then runs DefenderForge detections over them.

| Scenario | MITRE ATT&CK | Main detections |
|---|---|---|
| [mfa-fatigue.md](mfa-fatigue.md) | T1621 MFA Request Generation | KQL 02, KQL 12, Sigma MFA fatigue |
| [password-spray.md](password-spray.md) | T1110.003 Password Spraying | KQL 03, KQL 04, Sigma password spray |
| [token-theft.md](token-theft.md) | T1550.001 Application Access Token | Sigma token-replay indicator, KQL 01, KQL 12 |

Each walkthrough follows the same shape: objective → MITRE mapping →
prerequisites and warnings → synthetic simulation → expected detections →
investigation → response/containment → lessons.

## Rules for every scenario

- **Synthetic data only.** If you optionally replay KQL in a tenant, it must
  be a lab tenant with test users you own.
- **Never** spray passwords, spam MFA prompts, or handle real session tokens
  against any real system — including your own employer's or school's.
- Treat every detection threshold as a starting point to tune, and every
  indicator (especially token replay) as a prompt to corroborate, not proof.
