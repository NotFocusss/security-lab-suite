from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any


def get_connection(db_path: str) -> sqlite3.Connection:
    Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path: str) -> None:
    conn = get_connection(db_path)
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                event_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                src_ip TEXT,
                dst_host TEXT,
                username TEXT,
                raw TEXT,
                details_json TEXT NOT NULL
            )
            """
        )
        conn.commit()
    finally:
        conn.close()


def insert_event(db_path: str, event: dict[str, Any]) -> None:
    conn = get_connection(db_path)
    try:
        conn.execute(
            """
            INSERT INTO events (
                timestamp, event_type, severity, src_ip, dst_host, username, raw, details_json
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event["timestamp"],
                event["event_type"],
                event["severity"],
                event.get("src_ip"),
                event.get("dst_host"),
                event.get("username"),
                event.get("raw"),
                json.dumps(event, ensure_ascii=False),
            ),
        )
        conn.commit()
    finally:
        conn.close()


def fetch_events(db_path: str, limit: int = 50) -> list[sqlite3.Row]:
    conn = get_connection(db_path)
    try:
        rows = conn.execute(
            """
            SELECT id, timestamp, event_type, severity, src_ip, dst_host, username, raw
            FROM events
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
        return list(rows)
    finally:
        conn.close()


def count_events_by_type(db_path: str) -> list[sqlite3.Row]:
    conn = get_connection(db_path)
    try:
        rows = conn.execute(
            """
            SELECT event_type, COUNT(*) AS count
            FROM events
            GROUP BY event_type
            ORDER BY count DESC, event_type ASC
            """
        ).fetchall()
        return list(rows)
    finally:
        conn.close()


def top_source_ips(db_path: str, limit: int = 10) -> list[sqlite3.Row]:
    conn = get_connection(db_path)
    try:
        rows = conn.execute(
            """
            SELECT src_ip, COUNT(*) AS count
            FROM events
            WHERE src_ip IS NOT NULL AND src_ip != ''
            GROUP BY src_ip
            ORDER BY count DESC, src_ip ASC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
        return list(rows)
    finally:
        conn.close()


def fetch_auth_failures(db_path: str, limit: int = 1000) -> list[sqlite3.Row]:
    conn = get_connection(db_path)
    try:
        rows = conn.execute(
            """
            SELECT id, timestamp, event_type, severity, src_ip, username, raw
            FROM events
            WHERE event_type = 'auth_fail'
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
        return list(rows)
    finally:
        conn.close()