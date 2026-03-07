from __future__ import annotations

import re
import time
from pathlib import Path
from typing import Iterator

AUTH_FAIL_RE = re.compile(
    r"Failed password for (invalid user )?(?P<username>\S+) from (?P<src_ip>\S+)"
)

AUTH_SUCCESS_RE = re.compile(
    r"Accepted password for (?P<username>\S+) from (?P<src_ip>\S+)"
)


def parse_auth_lines(path: str) -> Iterator[dict]:
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        event = parse_auth_line(line)
        if event:
            yield event


def parse_auth_line(line: str) -> dict | None:
    line = line.strip()
    if not line:
        return None

    fail_match = AUTH_FAIL_RE.search(line)
    if fail_match:
        return {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "event_type": "auth_fail",
            "severity": "medium",
            "src_ip": fail_match.group("src_ip"),
            "dst_host": None,
            "username": fail_match.group("username"),
            "raw": line,
        }

    success_match = AUTH_SUCCESS_RE.search(line)
    if success_match:
        return {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "event_type": "auth_success",
            "severity": "low",
            "src_ip": success_match.group("src_ip"),
            "dst_host": None,
            "username": success_match.group("username"),
            "raw": line,
        }

    return None