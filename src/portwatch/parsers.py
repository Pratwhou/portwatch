from __future__ import annotations

import re

from .models import PortEntry

_SS_PROC_RE = re.compile(r'\("([^"]+)",pid=(\d+)')
_TASKLIST_RE = re.compile(r'^"([^"]+)","(\d+)"')


def split_host_port(endpoint: str) -> tuple[str, int] | None:
    """Split an endpoint like '127.0.0.1:3000', '[::1]:5432', or '*:80'."""
    token = endpoint.strip()
    if not token or token == "*:*":
        return None

    # Bracketed IPv6: [::1]:5432 or [::]:80
    if token.startswith("["):
        close_idx = token.find("]")
        if close_idx == -1 or close_idx + 1 >= len(token) or token[close_idx + 1] != ":":
            return None
        host = token[1:close_idx]
        port_str = token[close_idx + 2 :]
    else:
        colon_idx = token.rfind(":")
        if colon_idx == -1:
            return None
        host = token[:colon_idx]
        port_str = token[colon_idx + 1 :]

    # Strip interface zone suffixes like %lo or %eth0 on IPv6
    if "%" in host:
        host = host.split("%", 1)[0]

    if not port_str.isdigit():
        return None
    port = int(port_str)
    if not (0 < port <= 65535):
        return None
    return (host, port)


def parse_tasklist_csv(output: str) -> dict[int, str]:
    """Parse `tasklist /FO CSV /NH` output into a PID -> process name map."""
    mapping: dict[int, str] = {}
    for line in output.splitlines():
        m = _TASKLIST_RE.match(line.strip())
        if m:
            mapping[int(m.group(2))] = m.group(1)
    return mapping


def parse_netstat_windows(
    output: str,
    pid_names: dict[int, str] | None = None,
    proto: str = "all",
) -> list[PortEntry]:
    """Parse Windows `netstat -ano` output into PortEntry objects."""
    names = pid_names or {}
    proto_filter = proto.lower()
    entries: dict[tuple[str, str, int, int | None], PortEntry] = {}

    for raw in output.splitlines():
        parts = raw.split()
        if len(parts) < 4:
            continue
        p = parts[0].lower()
        if p not in {"tcp", "udp"}:
            continue
        if proto_filter != "all" and p != proto_filter:
            continue

        local_ep = split_host_port(parts[1])
        if local_ep is None:
            continue
        host, port = local_ep

        if p == "tcp":
            if len(parts) < 5:
                continue
            state = parts[3].upper()
            if state != "LISTENING":
                continue
            pid_str = parts[4]
        else:
            state = "LISTEN"
            pid_str = parts[3]

        pid = int(pid_str) if pid_str.isdigit() else None
        proc_name = names.get(pid, "unknown") if pid is not None else "unknown"
        entry = PortEntry(
            protocol=p,
            local_address=host,
            port=port,
            pid=pid,
            process_name=proc_name,
            state=state,
        )
        entries[(p, host, port, pid)] = entry

    return sorted(entries.values(), key=lambda e: (e.port, e.protocol, e.local_address))


def parse_ss_linux(output: str, proto: str = "all") -> list[PortEntry]:
    """Parse Linux `ss -H -lntup` or `ss -H -lnup` output into PortEntry objects."""
    proto_filter = proto.lower()
    entries: dict[tuple[str, str, int, int | None], PortEntry] = {}

    for raw in output.splitlines():
        line = raw.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 5:
            continue

        first = parts[0].lower()
        # Handle both `ss -lntup` (Netid State ...) and single-proto output (State ...)
        if first in {"tcp", "udp"}:
            p = first
            state = parts[1].upper()
            local_token = parts[4]
        else:
            p = "udp" if first == "unconn" else "tcp"
            state = parts[0].upper()
            local_token = parts[3]

        if proto_filter != "all" and p != proto_filter:
            continue
        if p == "tcp" and state != "LISTEN":
            continue

        local_ep = split_host_port(local_token)
        if local_ep is None:
            continue
        host, port = local_ep

        proc_match = _SS_PROC_RE.search(line)
        proc_name = proc_match.group(1) if proc_match else "unknown"
        pid = int(proc_match.group(2)) if proc_match else None

        entry = PortEntry(
            protocol=p,
            local_address=host,
            port=port,
            pid=pid,
            process_name=proc_name,
            state="LISTEN" if state == "UNCONN" else state,
        )
        entries[(p, host, port, pid)] = entry

    return sorted(entries.values(), key=lambda e: (e.port, e.protocol, e.local_address))


def parse_lsof_macos(output: str, proto: str = "all") -> list[PortEntry]:
    """Parse macOS/BSD `lsof -nP -i` listening socket lines into PortEntry objects."""
    proto_filter = proto.lower()
    entries: dict[tuple[str, str, int, int | None], PortEntry] = {}

    for raw in output.splitlines():
        line = raw.strip()
        if not line or line.startswith("COMMAND"):
            continue
        parts = line.split()
        if len(parts) < 9:
            continue

        proc_name = parts[0].replace("\\x20", " ")
        pid = int(parts[1]) if parts[1].isdigit() else None
        p = parts[7].lower()
        if p not in {"tcp", "udp"}:
            continue
        if proto_filter != "all" and p != proto_filter:
            continue

        name_col = " ".join(parts[8:])
        if p == "tcp" and "(LISTEN)" not in name_col:
            continue

        endpoint = parts[8]
        # Skip established remote arrow entries like host:port->remote:port
        if "->" in endpoint:
            continue
        local_ep = split_host_port(endpoint)
        if local_ep is None:
            continue
        host, port = local_ep

        entry = PortEntry(
            protocol=p,
            local_address=host,
            port=port,
            pid=pid,
            process_name=proc_name,
            state="LISTEN",
        )
        entries[(p, host, port, pid)] = entry

    return sorted(entries.values(), key=lambda e: (e.port, e.protocol, e.local_address))
