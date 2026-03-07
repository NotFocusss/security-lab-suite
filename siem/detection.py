from __future__ import annotations

from collections import defaultdict
from typing import List, Dict


def detect_bruteforce(events: List[dict], threshold: int = 3) -> List[dict]:
    """
    Detect repeated auth failures from the same IP.
    """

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