# Examples — synthetic data only

`signins_synthetic.json` is **invented demo data**, generated in code by
`defenderforge/demo.py`. It is not telemetry from any real Microsoft
tenant, and no Azure deployment is involved.

- Every user is `@contoso.example` (a reserved example domain).
- Every IP address is from the RFC 5737 documentation ranges
  (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) — these can never
  be real hosts.
- The scenarios are constructed so each of the eight detections fires at
  least once, next to ordinary traffic that fires none. Regenerate it with:

  ```bash
  python3 -c "import json; from defenderforge.demo import generate_raw; \
  print(json.dumps({'value': generate_raw()}, indent=2))" > examples/signins_synthetic.json
  ```

## Schema

The file uses the Microsoft Graph / Entra ID sign-in log shape, wrapped in
the Graph envelope `{"value": [...]}` (a bare JSON list is also accepted).
Fields consumed by `defenderforge/parser.py` — all optional, missing values
are tolerated:

| Field | Notes |
|---|---|
| `id` | Sign-in id (`synthetic-NNNN` here) |
| `createdDateTime` | ISO-8601 UTC |
| `userPrincipalName`, `userDisplayName` | |
| `ipAddress` | |
| `location.city`, `location.countryOrRegion` | |
| `location.geoCoordinates.latitude/longitude` | Used by impossible-travel |
| `status.errorCode`, `status.failureReason` | `0` = success; e.g. `50126` bad password, `500121` MFA denied |
| `clientAppUsed` | e.g. `Browser`, `IMAP`, `POP3`, `Exchange ActiveSync` |
| `authenticationRequirement` | `singleFactorAuthentication` / `multiFactorAuthentication` |
| `riskLevelAggregated`, `riskState` | Entra ID Protection risk (`none/low/medium/high`, `atRisk/remediated/dismissed/...`) |
| `conditionalAccessStatus` | |
| `appDisplayName` | |
| `authenticationDetails[]` | e.g. `resultDetail: "MFA push denied by user"` |
| `mfaDetail` | Optional, if present in your export |
| `sessionId` / `tokenId` | **Synthetic correlation field.** Real Entra exports do not always carry a stable session/token identifier, so DefenderForge accepts `sessionId` or `tokenId` when present to power the token-replay detection. In this synthetic file it is invented; treat the rule as a lab model of token-theft detection, not a claim about a specific Graph property. |

## Try it

```bash
python3 -m defenderforge analyze examples/signins_synthetic.json --db demo.db --report json
python3 -m defenderforge report --db demo.db --format csv
python3 -m defenderforge serve --db demo.db --port 8080
```
