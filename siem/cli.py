from __future__ import annotations

from pathlib import Path

import typer
from rich import print
from rich.table import Table

from .ingest import parse_auth_lines
from .store import fetch_events, init_db, insert_event
from .detection import detect_bruteforce

app = typer.Typer(add_completion=False)


@app.command("init-db")
def init_db_cmd(
    db: Path = typer.Option(Path("out/siem.db"), "--db"),
):
    init_db(str(db))
    print(f"[green]Initialized database:[/green] {db}")


@app.command("ingest-auth")
def ingest_auth_cmd(
    db: Path = typer.Option(Path("out/siem.db"), "--db"),
    input: Path = typer.Option(..., "--input", exists=True, file_okay=True, dir_okay=False),
):
    init_db(str(db))

    count = 0
    for event in parse_auth_lines(str(input)):
        insert_event(str(db), event)
        count += 1

    print(f"[green]Ingested auth events:[/green] {count}")


@app.command("show-events")
def show_events_cmd(
    db: Path = typer.Option(Path("out/siem.db"), "--db"),
    limit: int = typer.Option(20, "--limit"),
):
    rows = fetch_events(str(db), limit=limit)

    table = Table(title="SIEM Events")
    table.add_column("ID")
    table.add_column("Timestamp")
    table.add_column("Type")
    table.add_column("Severity")
    table.add_column("Source IP")
    table.add_column("User")

    for row in rows:
        table.add_row(
            str(row["id"]),
            row["timestamp"],
            row["event_type"],
            row["severity"],
            row["src_ip"] or "-",
            row["username"] or "-",
        )

    print(table)


@app.command("detect-bruteforce")
def detect_bruteforce_cmd(
    db: Path = typer.Option(Path("out/siem.db"), "--db"),
    threshold: int = typer.Option(3, "--threshold"),
):
    rows = fetch_events(str(db), limit=1000)

    events = []
    for r in rows:
        events.append(
            {
                "event_type": r["event_type"],
                "src_ip": r["src_ip"],
            }
        )

    alerts = detect_bruteforce(events, threshold)

    if not alerts:
        print("[yellow]No brute force activity detected[/yellow]")
        return

    table = Table(title="Brute Force Alerts")
    table.add_column("Source IP")
    table.add_column("Failed Attempts")

    for a in alerts:
        table.add_row(a["src_ip"], str(a["failed_attempts"]))

    print(table)


if __name__ == "__main__":
    app()