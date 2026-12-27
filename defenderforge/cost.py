"""Sentinel / Log Analytics ingestion cost estimator.

Pure functions, no I/O. Every number returned is an ESTIMATE built from
explicit, editable assumptions — not a quote. Default price assumptions
(as of writing, pay-as-you-go, typical West Europe / East US list prices):

* Log Analytics ingestion:  ~$2.76 per GB ingested
* Microsoft Sentinel:       ~$2.46 per GB ingested (on top of Log Analytics)
* Interactive retention:    first 90 days included with Sentinel; beyond
  that ~$0.10 per GB-month retained (assumption, editable)

Real bills vary by region, commitment tiers, data types (some Entra ID /
Microsoft 365 data is free or discounted), basic/auxiliary logs, archive
tier and negotiated pricing. Always check the Azure pricing calculator /
your agreement. 1 GB here = 1,000,000 KB (decimal, as billed).
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field

DAYS_PER_MONTH = 365.0 / 12.0
DEFAULT_LOG_ANALYTICS_PRICE_PER_GB = 2.76
DEFAULT_SENTINEL_PRICE_PER_GB = 2.46
DEFAULT_RETENTION_PRICE_PER_GB_MONTH = 0.10
INCLUDED_RETENTION_DAYS = 90
DEFAULT_AVG_EVENT_KB = 2.0

ASSUMPTION_NOTE = (
    "ESTIMATE only — editable price assumptions, not a quote. "
    "Check the Azure pricing calculator for your region/agreement."
)


@dataclass
class IngestionEstimate:
    events_per_day: float
    avg_event_kb: float
    gb_per_day: float
    gb_per_month: float

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class CostEstimate:
    events_per_day: float
    avg_event_kb: float
    gb_per_day: float
    gb_per_month: float
    retention_days: int
    price_per_gb: float  # combined ingestion price actually used
    ingestion_cost_monthly: float
    retention_cost_monthly: float
    total_monthly: float
    assumptions: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


def estimate_ingestion(events_per_day: float,
                       avg_event_kb: float = DEFAULT_AVG_EVENT_KB) -> IngestionEstimate:
    """GB/day and GB/month for a daily event volume (decimal GB)."""
    if events_per_day < 0:
        raise ValueError("events_per_day must be >= 0")
    if avg_event_kb <= 0:
        raise ValueError("avg_event_kb must be > 0")
    gb_per_day = events_per_day * avg_event_kb / 1_000_000.0
    return IngestionEstimate(
        events_per_day=float(events_per_day),
        avg_event_kb=float(avg_event_kb),
        gb_per_day=gb_per_day,
        gb_per_month=gb_per_day * DAYS_PER_MONTH,
    )


def estimate_monthly_cost(
    events_per_day: float,
    avg_event_kb: float = DEFAULT_AVG_EVENT_KB,
    retention_days: int = INCLUDED_RETENTION_DAYS,
    price_per_gb: float | None = None,
    log_analytics_price_per_gb: float = DEFAULT_LOG_ANALYTICS_PRICE_PER_GB,
    sentinel_price_per_gb: float = DEFAULT_SENTINEL_PRICE_PER_GB,
    retention_price_per_gb_month: float = DEFAULT_RETENTION_PRICE_PER_GB_MONTH,
) -> CostEstimate:
    """Estimated monthly Sentinel cost for an ingestion volume.

    ``price_per_gb``, when given, overrides the combined
    Log Analytics + Sentinel ingestion price. Retention beyond the
    included 90 days is charged per GB-month on the extra retained volume
    (``gb_per_day * extra_days`` GB held for a month).
    """
    if retention_days < 0:
        raise ValueError("retention_days must be >= 0")
    for name, price in (("price_per_gb", price_per_gb),
                        ("log_analytics_price_per_gb", log_analytics_price_per_gb),
                        ("sentinel_price_per_gb", sentinel_price_per_gb),
                        ("retention_price_per_gb_month", retention_price_per_gb_month)):
        if price is not None and price < 0:
            raise ValueError(f"{name} must be >= 0")
    ingestion = estimate_ingestion(events_per_day, avg_event_kb)
    combined = (price_per_gb if price_per_gb is not None
                else log_analytics_price_per_gb + sentinel_price_per_gb)
    ingestion_cost = ingestion.gb_per_month * combined
    extra_days = max(0, retention_days - INCLUDED_RETENTION_DAYS)
    retention_cost = ingestion.gb_per_day * extra_days * retention_price_per_gb_month
    return CostEstimate(
        events_per_day=ingestion.events_per_day,
        avg_event_kb=ingestion.avg_event_kb,
        gb_per_day=ingestion.gb_per_day,
        gb_per_month=ingestion.gb_per_month,
        retention_days=int(retention_days),
        price_per_gb=combined,
        ingestion_cost_monthly=ingestion_cost,
        retention_cost_monthly=retention_cost,
        total_monthly=ingestion_cost + retention_cost,
        assumptions={
            "note": ASSUMPTION_NOTE,
            "log_analytics_price_per_gb": log_analytics_price_per_gb,
            "sentinel_price_per_gb": sentinel_price_per_gb,
            "combined_price_per_gb_used": combined,
            "included_retention_days": INCLUDED_RETENTION_DAYS,
            "retention_price_per_gb_month_beyond_included": retention_price_per_gb_month,
            "days_per_month": DAYS_PER_MONTH,
            "gb_definition": "1 GB = 1,000,000 KB (decimal)",
        },
    )


def format_estimate(est: CostEstimate) -> str:
    """Human-readable CLI/dashboard rendering, assumptions included."""
    a = est.assumptions
    lines = [
        "Sentinel cost ESTIMATE (assumptions below — not a quote)",
        f"  Events/day:        {est.events_per_day:,.0f}  (avg {est.avg_event_kb:g} KB/event)",
        f"  Ingestion:         {est.gb_per_day:.3f} GB/day  |  {est.gb_per_month:.2f} GB/month",
        f"  Ingestion price:   ${est.price_per_gb:.2f}/GB combined "
        f"(Log Analytics ~${a['log_analytics_price_per_gb']:.2f} + "
        f"Sentinel ~${a['sentinel_price_per_gb']:.2f} per GB, pay-as-you-go assumption)",
        f"  Ingestion cost:    ${est.ingestion_cost_monthly:,.2f}/month",
        f"  Retention:         {est.retention_days} days "
        f"(first {a['included_retention_days']} included; beyond that "
        f"~${a['retention_price_per_gb_month_beyond_included']:.2f}/GB-month assumption)",
        f"  Retention cost:    ${est.retention_cost_monthly:,.2f}/month",
        f"  ESTIMATED TOTAL:   ${est.total_monthly:,.2f}/month",
        f"  {a['note']}",
    ]
    return "\n".join(lines)
