from __future__ import annotations

from dataclasses import dataclass


@dataclass(slots=True)
class GeoInfo:
    ip: str
    country: str | None = None
    city: str | None = None
    org: str | None = None


def enrich_ip(ip: str, timeout: float = 2.0) -> GeoInfo:
    """Enrich IP metadata from ip-api.com. Fails closed to keep analyzer robust."""
    try:
        import requests

        response = requests.get(
            f"http://ip-api.com/json/{ip}",
            params={"fields": "status,country,city,org"},
            timeout=timeout,
        )
        response.raise_for_status()
        payload = response.json()
        if payload.get("status") != "success":
            return GeoInfo(ip=ip)
        return GeoInfo(
            ip=ip,
            country=payload.get("country"),
            city=payload.get("city"),
            org=payload.get("org"),
        )
    except Exception:
        return GeoInfo(ip=ip)
