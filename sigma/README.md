# DefenderForge Sigma rules (lab)

Experimental Sigma versions of key DefenderForge detections, for learning and
portfolio purposes. They mirror the KQL rules in `../detections/` but have
**not been deployed or validated against a real tenant or SIEM backend**.
Field names follow the Microsoft Entra ID sign-in/audit log shape
(`resultType`, `userPrincipalName`, `ipAddress`, `clientAppUsed`, ...);
verify the exact field mapping of your pipeline (Sentinel, Splunk, Elastic,
...) with `sigma convert` and a backend before use.

Notes:

- Aggregation rules (MFA fatigue, password spray, brute force) use Sigma
  `count()` conditions with a `timeframe`; backend support varies.
- The impossible-travel rule is a deliberate pre-filter: a single-event Sigma
  rule cannot compute travel speed between two sign-ins. Pair it with a
  correlation rule or the KQL version.
- The token-replay rule is a triage indicator only; token replay cannot be
  proven from sign-in logs alone.

All data referenced is synthetic. Defensive use only.
