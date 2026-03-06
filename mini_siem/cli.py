from __future__ import annotations

import argparse
import json
from pathlib import Path

from .analyzer import analyze_logs
from .elastic import export_alerts


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Mini-SIEM log analyzer")
    parser.add_argument("--log-file", default="data/auth.log", help="Path to log file")
    parser.add_argument("--no-geo", action="store_true", help="Disable GeoIP enrichment")
    parser.add_argument(
        "--export-elastic",
        action="store_true",
        help="Export generated alerts to Elasticsearch",
    )
    parser.add_argument("--elastic-url", default="http://localhost:9200", help="Elasticsearch URL")
    parser.add_argument("--index", default="mini-siem-alerts", help="Elasticsearch index")
    parser.add_argument("--json", action="store_true", help="Print JSON report")
    return parser


def main() -> int:
    args = build_parser().parse_args()
    log_path = Path(args.log_file)

    if not log_path.exists():
        print(f"[error] log file not found: {log_path}")
        return 1

    lines = log_path.read_text().splitlines()
    report = analyze_logs(lines, enrich_geo=not args.no_geo)

    if args.export_elastic:
        exported_count = export_alerts(
            report["alerts"],
            elastic_url=args.elastic_url,
            index_name=args.index,
        )
        report["exported_alerts"] = exported_count

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"Total events: {report['total_events']}")
        print(f"Unique IPs: {report['unique_ips']}")
        print(f"Alerts: {len(report['alerts'])}")
        for alert in report["alerts"]:
            print(f"- [{alert['severity'].upper()}] {alert['message']} (count={alert.get('count')})")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
