from __future__ import annotations

from datetime import datetime

try:
    from elasticsearch import Elasticsearch
except ImportError:  # optional dependency
    Elasticsearch = None


def export_alerts(alerts: list[dict], index_name: str = "mini-siem-alerts", elastic_url: str = "http://localhost:9200") -> int:
    if Elasticsearch is None:
        return 0

    client = Elasticsearch(elastic_url)
    indexed = 0
    for alert in alerts:
        document = {**alert, "ingested_at": datetime.utcnow().isoformat()}
        client.index(index=index_name, document=document)
        indexed += 1
    return indexed
