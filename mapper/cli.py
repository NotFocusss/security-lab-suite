from __future__ import annotations

import asyncio
from pathlib import Path
from typing import List, Optional

import typer
from rich import print
from rich.table import Table

from .core import DEFAULT_PORTS, scan, write_inventory_json

app = typer.Typer(add_completion=False)


@app.command()
def scan_cmd(
    allowlist: Path = typer.Option(..., "--allowlist", exists=True, file_okay=True, dir_okay=False),
    i_own_this: bool = typer.Option(False, "--i-own-this"),
    out: Path = typer.Option(Path("out/inventory.json"), "--out"),
    ports: Optional[str] = typer.Option(None, "--ports"),
    timeout: float = typer.Option(0.6, "--timeout"),
    max_hosts: int = typer.Option(256, "--max-hosts"),
    global_concurrency: int = typer.Option(128, "--global-concurrency"),
    per_host_concurrency: int = typer.Option(64, "--per-host-concurrency"),
    rate_delay: float = typer.Option(0.0, "--rate-delay"),
):
    if not i_own_this:
        raise typer.BadParameter(
            "Refusing to scan. Pass --i-own-this to confirm you own or operate the targets."
        )

    if ports:
        port_list: List[int] = []

        for part in ports.split(","):
            part = part.strip()
            if not part:
                continue

            # Handle ranges like 1-1024
            if "-" in part:
                start_str, end_str = part.split("-", 1)

                start = int(start_str)
                end = int(end_str)

                if start < 1 or end > 65535 or start > end:
                    raise typer.BadParameter(f"Invalid port range: {part}")

                port_list.extend(range(start, end + 1))

            else:
                port = int(part)

                if port < 1 or port > 65535:
                    raise typer.BadParameter(f"Invalid port: {port}")

                port_list.append(port)

        # Remove duplicates
        port_list = sorted(set(port_list))

        if not port_list:
            raise typer.BadParameter("No valid ports provided.")

    else:
        port_list = DEFAULT_PORTS

    out.parent.mkdir(parents=True, exist_ok=True)

    inventories = asyncio.run(
        scan(
            allowlist_path=str(allowlist),
            ports=port_list,
            timeout_s=timeout,
            max_hosts=max_hosts,
            global_concurrency=global_concurrency,
            per_host_concurrency=per_host_concurrency,
            rate_limit_delay_s=rate_delay,
        )
    )

    write_inventory_json(inventories, str(out))

    table = Table(title="Network Mapper Inventory")
    table.add_column("Host", style="bold")
    table.add_column("Port")
    table.add_column("Service")
    table.add_column("Banner")

    for inv in inventories:
        if not inv.ports:
            table.add_row(inv.host, "-", "-", "-")
            continue

        first = True
        for p in inv.ports:
            banner = (p.banner[:60] + "...") if p.banner and len(p.banner) > 60 else (p.banner or "-")
            if first:
                table.add_row(inv.host, str(p.port), p.service_guess or "-", banner)
                first = False
            else:
                table.add_row("", str(p.port), p.service_guess or "-", banner)

    print(table)
    print(f"[green]Wrote inventory:[/green] {out}")


if __name__ == "__main__":
    app()