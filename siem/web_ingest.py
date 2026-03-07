import re
import time
from pathlib import Path
from typing import Iterator

NGINX_LOG_RE = re.compile(
    r'(?P<src_ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] "(?P<method>\S+) (?P<path>\S+) \S+" (?P<status>\d+)'
)


def parse_nginx_lines(path: str) -> Iterator[dict]:
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        match = NGINX_LOG_RE.search(line)
        if not match:
            continue

        yield {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "event_type": "http_request",
            "severity": "low",
            "src_ip": match.group("src_ip"),
            "path": match.group("path"),
            "status": int(match.group("status")),
            "raw": line,
        }