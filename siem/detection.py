from __future__ import annotations

from collections import defaultdict
from typing import Dict, List


def detect_bruteforce(events: List[dict], threshold: int = 3) -> List[dict]:
    failures: Dict[str, int] = defaultdict(int)

    for event in events:
        if event["event_type"] == "auth_fail":
            ip = event.get("src_ip")
            if ip:
                failures[ip] += 1

    alerts = []

    for ip, count in failures.items():
        if count >= threshold:
            alerts.append(
                {
                    "event_type": "bruteforce_alert",
                    "severity": "high",
                    "src_ip": ip,
                    "failed_attempts": count,
                }
            )

    return alerts


def count_auth_failures_by_ip(events: List[dict]) -> Dict[str, int]:
    failures: Dict[str, int] = defaultdict(int)

    for event in events:
        if event.get("event_type") == "auth_fail" and event.get("src_ip"):
            failures[event["src_ip"]] += 1

    return dict(failures)


def detect_web_scan(events, threshold=10):
    scans = {}

    for e in events:
        if e.get("event_type") != "http_request":
            continue

        if e.get("status") != 404:
            continue

        ip = e.get("src_ip")
        scans[ip] = scans.get(ip, 0) + 1

    alerts = []

    for ip, count in scans.items():
        if count >= threshold:
            alerts.append(
                {
                    "event_type": "web_scan_alert",
                    "src_ip": ip,
                    "requests": count,
                }
            )

    return alerts