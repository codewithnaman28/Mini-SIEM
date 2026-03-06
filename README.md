# Mini-SIEM
A lightweight SIEM system that detects brute-force login attempts and visualizes attack patterns.

A lightweight Log Analyzer + Intrusion Detection System (IDS) built with Python, Regex, Flask, optional Elasticsearch, and GeoIP enrichment.

## Features

- Parse Linux-style auth/web logs with regex.
- Detect brute-force login attempts.
- Detect suspicious high-volume IP activity.
- Generate structured alerts with severity.
- Optional GeoIP enrichment via `ip-api.com`.
- Optional Elasticsearch alert export.
- Flask dashboard + JSON API report endpoint.
- CLI mode for batch analysis.

## Project Structure

- `app.py` - Flask dashboard and API.
- `mini_siem/log_parser.py` - Regex parser for log lines.
- `mini_siem/analyzer.py` - IDS detection logic and report generation.
- `mini_siem/geoip.py` - GeoIP enrichment helper.
- `mini_siem/elastic.py` - Optional Elasticsearch exporter.
- `mini_siem/cli.py` - CLI runner for local/cron use.
- `data/auth.log` - Sample log dataset.

## How IDS and SIEM Functionality Is Used Here

This project combines **IDS-style detection logic** with **SIEM-style aggregation and visibility**:

### IDS (Intrusion Detection System) behavior in this project

The IDS part is implemented in `mini_siem/analyzer.py` and focuses on detecting suspicious security patterns from parsed logs:

- **Brute-force detection**: multiple failed login events from the same IP within a short time window trigger a high-severity alert.
- **Suspicious IP volume detection**: unusually high request/event counts from a single IP trigger a medium-severity alert.
- **Alert generation**: detections are converted into structured alert objects (`type`, `severity`, `message`, `ip`, `count`).

### SIEM (Security Information and Event Management) behavior in this project

The SIEM part is the event pipeline and operational visibility around those detections:

1. **Log ingestion**
   - Input logs are read from `data/auth.log`, dashboard form input, or CLI-selected files.
2. **Normalization/parsing**
   - Raw text is normalized with regex into structured fields (`timestamp`, `service`, `message`, `source_ip`).
3. **Correlation and analysis**
   - Parsed events are analyzed for attack patterns (IDS rules above).
4. **Enrichment**
   - Optional GeoIP adds context (`country`, `city`, `org`) for source IPs.
5. **Presentation and triage**
   - Flask dashboard/API expose event totals, top IPs, and alert list for analyst review.
6. **Optional alert export**
   - Alerts can be pushed to Elasticsearch for retention, search, and downstream dashboards.

In short: **IDS = detection rules**, while **SIEM = collection + normalization + correlation + enrichment + visualization/export**. This repository implements both in a lightweight, single-project workflow.

## How to Implement (Step-by-Step)

### 1) Create and activate a virtual environment

```bash
python -m venv .venv
source .venv/bin/activate
```

### 2) Install dependencies

```bash
pip install -r requirements.txt
```

### 3) Run it in CLI mode (fastest way to validate)

```bash
python -m mini_siem.cli --log-file data/auth.log --json --no-geo
```

Optional flags:

- `--export-elastic --elastic-url http://localhost:9200 --index mini-siem-alerts`
- remove `--no-geo` to enable GeoIP lookup.

### 4) Run the dashboard

```bash
python app.py
```

Open: `http://localhost:5000`

### 5) Feed real logs

Use one of these patterns:

- Replace `data/auth.log` with your own source file.
- Paste logs into the dashboard text area.
- Schedule CLI execution with cron/systemd for periodic scanning.

### 6) Integrate with Elasticsearch (optional)

Start Elasticsearch and run:

```bash
python -m mini_siem.cli --log-file data/auth.log --export-elastic --no-geo
```

The tool writes alerts to `mini-siem-alerts` (or your custom `--index`).

## API

- `GET /api/report` returns a JSON report from `data/auth.log`.

## Tests

```bash
pytest
```

## Notes

- GeoIP depends on outbound network access to `ip-api.com`.
- Elasticsearch export is optional and only works if Elasticsearch is running and reachable.

## Troubleshooting Dashboard

If `python app.py` fails:

- Ensure dependencies are installed: `pip install -r requirements.txt`.
- Verify Flask is available: `python -c "import flask; print(flask.__version__)"`.
- If you only need detection first, use CLI mode:
  `python -m mini_siem.cli --log-file data/auth.log --json --no-geo`.