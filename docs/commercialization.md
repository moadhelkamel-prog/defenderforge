# DefenderForge — Commercialization: Honest Positioning

## The honest headline

DefenderForge does **not** compete with Microsoft, and it is **not
sellable as a product today**. Microsoft Defender/Sentinel are
planet-scale platforms with threat-intelligence teams behind them.
Claiming otherwise to a client would be dishonest and would collapse at
the first technical question.

What *is* realistic: **selling a service to PMEs** (small/medium
companies) that already pay for Microsoft 365 but have nobody watching
their identity logs. You are not selling software that beats Microsoft —
you are selling *attention, tuning, and reporting* on top of Microsoft's
own telemetry, using DefenderForge as your tooling.

## Positioning vs Microsoft (complement, not replacement)

| | Microsoft Sentinel/Defender | DefenderForge service |
|---|---|---|
| Telemetry & intelligence | Global, first-party | Consumes Entra ID logs only |
| Detections | Thousands, ML-backed | 8 focused identity rules + KQL pack |
| Who watches alerts | Client must staff a SOC | **You** — that is the product |
| Price | Per-GB ingestion + licences | Flat monthly service fee |
| Fit | Enterprises with security teams | PMEs with M365 and no SOC |

Pitch sentence: *"You already pay for Microsoft 365. I watch your
sign-in logs every day for attacks Microsoft flags but nobody in your
company reads, and I send you a clear monthly report."*

## Packaging options (estimates — validate with real clients)

1. **Audit one-shot**: 2-week analysis of sign-in logs, findings report,
   Conditional Access recommendations. Fixed fee. Easiest first sale.
2. **Monthly monitoring**: scheduled ingestion, alert triage during
   business hours, monthly report. Monthly retainer per tenant.
3. **Setup + tuning**: deploy KQL rules/playbook in the client's Sentinel,
   tune thresholds, train their IT contact. Project fee.

Pricing must cover: your time (triage is the real cost), hosting,
licence gaps, support, taxes, and margin. Do not price like software
(near-zero marginal cost) — price like a service (your hours). Any
figures you quote are estimates until a client signs.

## What must happen before any sale

1. Finish the production-readiness checklist in
   [deployment-runbook.md](deployment-runbook.md) — real-tenant
   validation first, pilot with one friendly client (free/discounted,
   with written consent) second.
2. Legal basics: business registration, contract with liability limits,
   DPA for personal data (sign-in logs), invoicing.
3. Support commitments you can actually keep (hours, response times).
   A 24/7 promise from one student is a liability, not a feature.
4. Maintenance: Microsoft API/licensing changes, rule tuning, updates —
   budget recurring hours per client.
5. Never promise "you will not be hacked." Promise detection,
   visibility, and response process.

## Why this can still be a strong asset

Even before any sale, DefenderForge demonstrates detection engineering,
Microsoft-stack fluency, IaC, testing discipline, and honest engineering
judgment — exactly what SOC/Microsoft-ecosystem employers screen for.
The service path and the employment path reinforce each other.
