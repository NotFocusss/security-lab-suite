from __future__ import annotations

import time
from pathlib import Path

import typer
from rich import print
from rich.table import Table

from .detection import count_auth_failures_by_ip, detect_bruteforce
from .ingest import parse_auth_line, parse_auth_lines
from .store import fetch_events, init_db, insert_event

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


@app.command("monitor-auth")
def monitor_auth_cmd(
    db: Path = typer.Option(Path("out/siem.db"), "--db"),
    input: Path = typer.Option(..., "--input", exists=True, file_okay=True, dir_okay=False),
    threshold: int = typer.Option(3, "--threshold"),
    interval: float = typer.Option(1.0, "--interval"),
):
    init_db(str(db))

    print(f"[green]Monitoring auth log:[/green] {input}")
    print(f"[green]Database:[/green] {db}")
    print(f"[green]Threshold:[/green] {threshold}")
    print("[cyan]Press Ctrl+C to stop[/cyan]")

    seen_failures: dict[str, int] = {}
    file_path = Path(input)

    with file_path.open("r", encoding="utf-8") as f:
        f.seek(0, 2)

        try:
            while True:
                line = f.readline()

                if not line:
                    time.sleep(interval)
                    continue

                event = parse_auth_line(line)
                if not event:
                    continue

                insert_event(str(db), event)

                src_ip = event.get("src_ip") or "-"
                username = event.get("username") or "-"
                print(
                    f"[white]event[/white] type={event['event_type']} "
                    f"src_ip={src_ip} user={username}"
                )

                rows = fetch_events(str(db), limit=1000)
                events = [
                    {
                        "event_type": r["event_type"],
                        "src_ip": r["src_ip"],
                    }
                    for r in rows
                ]

                failure_counts = count_auth_failures_by_ip(events)

                for ip, count in failure_counts.items():
                    previous = seen_failures.get(ip, 0)
                    if count >= threshold and previous < threshold:
                        print(
                            f"[bold red]ALERT[/bold red] brute force suspected "
                            f"src_ip={ip} failed_attempts={count}"
                        )
                    seen_failures[ip] = count

        except KeyboardInterrupt:
            print("\n[yellow]Stopped monitoring[/yellow]")


if __name__ == "__main__":
    app()
    
    
@app.command("detect-webscan")
def detect_webscan_cmd(
    db: Path = typer.Option(Path("out/siem.db"), "--db"),
    threshold: int = typer.Option(10, "--threshold"),
):
    rows = fetch_events(str(db), limit=2000)

    events = []
    for r in rows:
        events.append(
            {
                "event_type": r["event_type"],
                "src_ip": r["src_ip"],
            }
        )

    from .detection import detect_web_scan

    alerts = detect_web_scan(events, threshold)

    if not alerts:
        print("[yellow]No scan activity detected[/yellow]")
        return

    table = Table(title="Web Scan Alerts")
    table.add_column("Source IP")
    table.add_column("Requests")

    for a in alerts:
        table.add_row(a["src_ip"], str(a["requests"]))

    print(table)