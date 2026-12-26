"""Optional read-only Docker annotations; no runtime dependencies."""
from __future__ import annotations

from dataclasses import replace
import json
import re
import subprocess

from .models import PortEntry
from .parsers import split_host_port


def parse_docker_ports(output: str) -> dict[tuple[str, str, int], list[str]]:
    """Parse one JSON docker-ps record per line, keeping published host endpoints."""
    ports: dict[tuple[str, str, int], list[str]] = {}
    for line in output.splitlines():
        try:
            row = json.loads(line)
        except (ValueError, TypeError):
            continue
        if not isinstance(row, dict) or not isinstance(row.get("Names"), str) or not isinstance(row.get("Ports"), str):
            continue
        name = row["Names"]
        for mapping in row["Ports"].split(","):
            match = re.fullmatch(r"\s*(.+)->\d+/(tcp|udp)\s*", mapping)
            if not match:
                continue
            endpoint = split_host_port(match[1])
            if endpoint:
                host, port = endpoint
                names = ports.setdefault((match[2], host, port), [])
                if name not in names:
                    names.append(name)
    return ports


def annotate_docker(entries: list[PortEntry]) -> list[PortEntry]:
    try:
        result = subprocess.run(["docker", "ps", "--format", "{{json .}}"], capture_output=True, text=True, timeout=2, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return entries
    if result.returncode:
        return entries
    mappings = parse_docker_ports(result.stdout)
    annotated = []
    for entry in entries:
        names = []
        for (proto, host, port), containers in mappings.items():
            if proto == entry.protocol.lower() and port == entry.port and host == entry.local_address.strip("[]"):
                names.extend(name for name in containers if name not in names)
        annotated.append(replace(entry, process_name=f"{entry.process_name} ({', '.join(names)})") if names else entry)
    return annotated
