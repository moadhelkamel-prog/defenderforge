"""Geographic helpers: haversine distance and implied travel speed."""
from __future__ import annotations

import math
from typing import Optional

EARTH_RADIUS_KM = 6371.0088


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Great-circle distance in kilometres between two coordinates."""
    phi1, phi2 = math.radians(lat1), math.radians(lat2)
    d_phi = math.radians(lat2 - lat1)
    d_lambda = math.radians(lon2 - lon1)
    a = math.sin(d_phi / 2) ** 2 + math.cos(phi1) * math.cos(phi2) * math.sin(d_lambda / 2) ** 2
    return 2 * EARTH_RADIUS_KM * math.asin(min(1.0, math.sqrt(a)))


def implied_speed_kmh(distance_km: float, delta_seconds: float) -> Optional[float]:
    """Speed needed to cover ``distance_km`` in ``delta_seconds``.

    Returns ``None`` for a non-positive time delta (caller decides how to
    treat simultaneous sign-ins; detections treat it as infinite speed
    when the distance is large).
    """
    if delta_seconds <= 0:
        return None
    return distance_km / (delta_seconds / 3600.0)
