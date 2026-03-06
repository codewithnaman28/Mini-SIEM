from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import asdict, dataclass
from datetime import timedelta

from .geoip import enrich_ip
from .log_parser import LogEntry, parse_logs

FAILED_LOGIN_KEYWORDS = (
    "failed password",
    "authentication failure",
    "invalid user",
)


@dataclass(slots=True)
class Alert:
    severity: str
    type: str
    message: str
    ip: str | None = None
    count: int | None = None
    details: dict | None = None


def _is_failed_login(entry: LogEntry) -> bool:
    return any(keyword in entry.message.lower() for keyword in FAILED_LOGIN_KEYWORDS)


def detect_bruteforce(entries: list[LogEntry], threshold: int = 5, window_minutes: int = 5) -> list[Alert]:
    by_ip: dict[str, list[LogEntry]] = defaultdict(list)
    for entry in entries:
        if entry.source_ip and _is_failed_login(entry):
            by_ip[entry.source_ip].append(entry)

    alerts: list[Alert] = []
    window = timedelta(minutes=window_minutes)

    for ip, failed_entries in by_ip.items():
        dated = [entry for entry in failed_entries if entry.timestamp is not None]
        if len(dated) < threshold:
            continue

        dated.sort(key=lambda event: event.timestamp)
        left = 0
        max_in_window = 0

        for right, current in enumerate(dated):
            while current.timestamp - dated[left].timestamp > window:
                left += 1
            max_in_window = max(max_in_window, right - left + 1)

        if max_in_window >= threshold:
            alerts.append(
                Alert(
                    severity="high",
                    type="brute_force",
                    message=f"Detected possible brute-force activity from {ip}",
                    ip=ip,
                    count=max_in_window,
                )
            )

    return alerts


def detect_suspicious_ips(entries: list[LogEntry], threshold: int = 15) -> list[Alert]:
    ip_hits = Counter(entry.source_ip for entry in entries if entry.source_ip)
    alerts: list[Alert] = []
    for ip, count in ip_hits.items():
        if count >= threshold:
            alerts.append(
                Alert(
                    severity="medium",
                    type="suspicious_ip",
                    message=f"High activity volume from {ip}",
                    ip=ip,
                    count=count,
                )
            )
    return alerts


def analyze_logs(lines: list[str], enrich_geo: bool = True) -> dict:
    entries = parse_logs(lines)
    brute_force_alerts = detect_bruteforce(entries)
    suspicious_alerts = detect_suspicious_ips(entries)
    alerts = brute_force_alerts + suspicious_alerts

    ip_summary = Counter(entry.source_ip for entry in entries if entry.source_ip)

    geo = {}
    if enrich_geo:
        for ip in ip_summary:
            geo[ip] = asdict(enrich_ip(ip))

    return {
        "total_events": len(entries),
        "unique_ips": len(ip_summary),
        "alerts": [asdict(alert) for alert in alerts],
        "top_ips": [{"ip": ip, "count": count} for ip, count in ip_summary.most_common(10)],
        "geoip": geo,
    }
