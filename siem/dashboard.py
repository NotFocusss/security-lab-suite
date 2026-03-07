from __future__ import annotations

import json
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates

from .detection import detect_bruteforce
from .store import count_events_by_type, fetch_auth_failures, fetch_events, top_source_ips

app = FastAPI(title="Security Lab Suite Dashboard")

templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))

DB_PATH = "out/siem.db"


def load_inventory():
    path = Path("out/inventory.json")
    if not path.exists():
        return []

    with path.open("r", encoding="utf-8") as f:
        data = json.load(f)

    hosts = []
    for h in data.get("hosts", []):
        for p in h.get("ports", []):
            hosts.append(
                {
                    "host": h["host"],
                    "port": p["port"],
                    "service": p.get("service_guess") or "-",
                }
            )
    return hosts


@app.get("/", response_class=HTMLResponse)
def index(request: Request):
    recent_events = fetch_events(DB_PATH, limit=20)
    event_type_counts = count_events_by_type(DB_PATH)
    source_ips = top_source_ips(DB_PATH, limit=10)
    inventory = load_inventory()

    auth_fail_rows = fetch_auth_failures(DB_PATH, limit=1000)
    auth_fail_events = [
        {
            "event_type": row["event_type"],
            "src_ip": row["src_ip"],
        }
        for row in auth_fail_rows
    ]
    bruteforce_alerts = detect_bruteforce(auth_fail_events, threshold=2)

    chart_event_labels = [row["event_type"] for row in event_type_counts]
    chart_event_values = [row["count"] for row in event_type_counts]

    chart_ip_labels = [row["src_ip"] for row in source_ips]
    chart_ip_values = [row["count"] for row in source_ips]

    return templates.TemplateResponse(
        "index.html",
        {
            "request": request,
            "recent_events": recent_events,
            "event_type_counts": event_type_counts,
            "source_ips": source_ips,
            "bruteforce_alerts": bruteforce_alerts,
            "inventory": inventory,
            "chart_event_labels": json.dumps(chart_event_labels),
            "chart_event_values": json.dumps(chart_event_values),
            "chart_ip_labels": json.dumps(chart_ip_labels),
            "chart_ip_values": json.dumps(chart_ip_values),
        },
    )