from __future__ import annotations

from pathlib import Path

from flask import Flask, jsonify, render_template, request

from mini_siem.analyzer import analyze_logs
from mini_siem.elastic import export_alerts

app = Flask(__name__)
LOG_FILE = Path("data/auth.log")


def _load_lines(uploaded_text: str | None = None) -> list[str]:
    if uploaded_text:
        return [line for line in uploaded_text.splitlines() if line.strip()]
    if LOG_FILE.exists():
        return LOG_FILE.read_text().splitlines()
    return []


@app.route("/", methods=["GET", "POST"])
def dashboard():
    uploaded_logs = request.form.get("logs") if request.method == "POST" else None
    enrich_geo = request.form.get("enrich_geo", "on") == "on"
    lines = _load_lines(uploaded_logs)

    try:
        report = analyze_logs(lines, enrich_geo=enrich_geo)
    except Exception as exc:
        report = {
            "total_events": 0,
            "unique_ips": 0,
            "alerts": [
                {
                    "severity": "high",
                    "type": "analysis_error",
                    "message": f"Analyzer failed: {exc}",
                    "ip": None,
                    "count": None,
                }
            ],
            "top_ips": [],
            "geoip": {},
        }

    if request.form.get("export_elastic") == "on":
        report["exported_alerts"] = export_alerts(report["alerts"])

    return render_template("dashboard.html", report=report, lines=len(lines), enrich_geo=enrich_geo)


@app.route("/api/report")
def api_report():
    report = analyze_logs(_load_lines(), enrich_geo=False)
    return jsonify(report)


if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5000)
