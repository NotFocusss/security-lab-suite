from __future__ import annotations

import asyncio
import ipaddress
import json
import socket
import time
from dataclasses import dataclass
from typing import Iterable, List, Optional


DEFAULT_PORTS = [22, 80, 443, 3389, 5432, 6379, 27017]


@dataclass(frozen=True)
class PortResult:
    port: int
    protocol: str = "tcp"
    service_guess: Optional[str] = None
    banner: Optional[str] = None


@dataclass(frozen=True)
class HostInventory:
    host: str
    ports: List[PortResult]
    timestamp: str
    source: str = "mapper"


def parse_allowlist_cidrs(path: str) -> List[ipaddress._BaseNetwork]:
    nets: List[ipaddress._BaseNetwork] = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            nets.append(ipaddress.ip_network(s, strict=False))
    if not nets:
        raise ValueError("Allowlist is empty.")
    return nets


def iter_hosts(nets: Iterable[ipaddress._BaseNetwork], max_hosts: int) -> List[str]:
    hosts: List[str] = []
    for net in nets:
        if net.num_addresses == 1:
            hosts.append(str(net.network_address))
        else:
            for h in net.hosts():
                hosts.append(str(h))
                if len(hosts) >= max_hosts:
                    return hosts
    return hosts


async def _connect_check(host: str, port: int, timeout_s: float) -> bool:
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host=host, port=port),
            timeout=timeout_s,
        )
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return True
    except Exception:
        return False


def _guess_service(port: int) -> Optional[str]:
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return None
    
async def _grab_banner(host: str, port: int, timeout_s: float) -> Optional[str]:
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host=host, port=port),
            timeout=timeout_s,
        )

        banner = None

        if port in (80, 8080, 8000):
            writer.write(b"HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n")
            await writer.drain()
            data = await asyncio.wait_for(reader.read(256), timeout=timeout_s)
            banner = data.decode(errors="ignore").strip().replace("\r", " ").replace("\n", " ")

        elif port == 22:
            data = await asyncio.wait_for(reader.read(256), timeout=timeout_s)
            banner = data.decode(errors="ignore").strip().replace("\r", " ").replace("\n", " ")

        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass

        return banner or None

    except Exception:
        return None


async def scan_host(
    host: str,
    ports: List[int],
    timeout_s: float,
    per_host_concurrency: int,
    rate_limit_delay_s: float,
) -> HostInventory:
    sem = asyncio.Semaphore(per_host_concurrency)
    open_ports: List[PortResult] = []

    async def probe(port: int) -> None:
        async with sem:
            ok = await _connect_check(host, port, timeout_s)
            if ok:
                banner = await _grab_banner(host, port, timeout_s)
                open_ports.append(
                    PortResult(
                        port=port,
                        protocol="tcp",
                        service_guess=_guess_service(port),
                        banner=banner,
                    )
                )
            if rate_limit_delay_s > 0:
                await asyncio.sleep(rate_limit_delay_s)

    await asyncio.gather(*(probe(port) for port in ports))
    open_ports.sort(key=lambda x: x.port)

    return HostInventory(
        host=host,
        ports=open_ports,
        timestamp=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    )


async def scan(
    allowlist_path: str,
    ports: List[int] | None = None,
    timeout_s: float = 0.6,
    max_hosts: int = 256,
    global_concurrency: int = 128,
    per_host_concurrency: int = 64,
    rate_limit_delay_s: float = 0.0,
) -> List[HostInventory]:
    nets = parse_allowlist_cidrs(allowlist_path)
    hosts = iter_hosts(nets, max_hosts=max_hosts)
    ports = ports or DEFAULT_PORTS

    sem = asyncio.Semaphore(global_concurrency)
    results: List[HostInventory] = []

    async def run_one(host: str) -> None:
        async with sem:
            inv = await scan_host(
                host=host,
                ports=ports,
                timeout_s=timeout_s,
                per_host_concurrency=per_host_concurrency,
                rate_limit_delay_s=rate_limit_delay_s,
            )
            results.append(inv)

    await asyncio.gather(*(run_one(host) for host in hosts))
    results.sort(key=lambda x: x.host)
    return results


def write_inventory_json(inventories: List[HostInventory], out_path: str) -> None:
    payload = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "count_hosts": len(inventories),
        "hosts": [
            {
                "host": inv.host,
                "timestamp": inv.timestamp,
                "source": inv.source,
                "ports": [
                    {
                        "port": p.port,
                        "protocol": p.protocol,
                        "service_guess": p.service_guess,
                        "banner": p.banner,
                    }
                    for p in inv.ports
                ],
            }
            for inv in inventories
        ],
    }

    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
        
        
def write_topology_dot(inventories: List[HostInventory], out_path: str) -> None:
    lines = [
        "graph network {",
        '  rankdir="LR";',
        '  "scanner" [shape=box];',
    ]

    for inv in inventories:
        host_node = inv.host
        lines.append(f'  "{host_node}" [shape=ellipse];')
        lines.append(f'  "scanner" -- "{host_node}";')

        for p in inv.ports:
            label = f"{inv.host}:{p.port}"
            service = p.service_guess or "unknown"
            lines.append(f'  "{label}" [shape=note, label="{p.port}/{service}"];')
            lines.append(f'  "{host_node}" -- "{label}";')

    lines.append("}")

    with open(out_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))