from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime

LOG_PATTERN = re.compile(
    r"^(?P<timestamp>\w+\s+\d+\s+\d+:\d+:\d+)\s+"
    r"(?P<host>[\w.-]+)\s+"
    r"(?P<service>[\w/.-]+)(?:\[(?P<pid>\d+)\])?:\s+"
    r"(?P<message>.+)$"
)

IP_PATTERN = re.compile(r"(?<!\d)(?:\d{1,3}\.){3}\d{1,3}(?!\d)")


@dataclass(slots=True)
class LogEntry:
    raw: str
    timestamp: datetime | None
    host: str | None
    service: str | None
    pid: int | None
    message: str
    source_ip: str | None


def parse_line(line: str, year: int | None = None) -> LogEntry | None:
    match = LOG_PATTERN.match(line.strip())
    if not match:
        return None

    timestamp_text = match.group("timestamp")
    parsed_timestamp: datetime | None = None
    if year is None:
        year = datetime.utcnow().year
    try:
        parsed_timestamp = datetime.strptime(f"{year} {timestamp_text}", "%Y %b %d %H:%M:%S")
    except ValueError:
        parsed_timestamp = None

    pid_text = match.group("pid")
    ip_match = IP_PATTERN.search(match.group("message"))

    return LogEntry(
        raw=line.rstrip("\n"),
        timestamp=parsed_timestamp,
        host=match.group("host"),
        service=match.group("service"),
        pid=int(pid_text) if pid_text else None,
        message=match.group("message"),
        source_ip=ip_match.group(0) if ip_match else None,
    )


def parse_logs(lines: list[str]) -> list[LogEntry]:
    entries: list[LogEntry] = []
    for line in lines:
        parsed = parse_line(line)
        if parsed:
            entries.append(parsed)
    return entries
