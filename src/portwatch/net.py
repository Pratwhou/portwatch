from __future__ import annotations

import socket
import time


def parse_port_spec(spec: str) -> list[int]:
    """Parse '3000', '3000,5173', or '8000-8003' into a sorted unique list of ports."""
    ports: set[int] = set()
    for chunk in spec.split(","):
        token = chunk.strip()
        if not token:
            continue
        if "-" in token:
            start_s, end_s = token.split("-", 1)
            if not start_s.strip().isdigit() or not end_s.strip().isdigit():
                raise ValueError(f"Invalid port range: {token!r}")
            start, end = int(start_s.strip()), int(end_s.strip())
            if start > end or start < 1 or end > 65535:
                raise ValueError(f"Port range out of bounds (1-65535): {token!r}")
            ports.update(range(start, end + 1))
        else:
            if not token.isdigit():
                raise ValueError(f"Invalid port number: {token!r}")
            port = int(token)
            if not (1 <= port <= 65535):
                raise ValueError(f"Port out of bounds (1-65535): {port}")
            ports.add(port)
    if not ports:
        raise ValueError(f"No valid ports found in {spec!r}")
    return sorted(ports)


def parse_target(target: str) -> tuple[str, int]:
    """Parse 'host:port', '[::1]:port', or bare 'port' (defaults to 127.0.0.1)."""
    token = target.strip()
    if token.isdigit():
        port = int(token)
        if not (1 <= port <= 65535):
            raise ValueError(f"Port out of bounds (1-65535): {port}")
        return ("127.0.0.1", port)
    if token.startswith("["):
        close_idx = token.find("]")
        if close_idx == -1 or close_idx + 1 >= len(token) or token[close_idx + 1] != ":":
            raise ValueError(f"Invalid target: {target!r}")
        host = token[1:close_idx]
        port_s = token[close_idx + 2 :]
    else:
        colon_idx = token.rfind(":")
        if colon_idx == -1:
            raise ValueError(f"Invalid target (expected port or host:port): {target!r}")
        host = token[:colon_idx]
        port_s = token[colon_idx + 1 :]
    if not port_s.isdigit():
        raise ValueError(f"Invalid port in target: {target!r}")
    port = int(port_s)
    if not (1 <= port <= 65535):
        raise ValueError(f"Port out of bounds (1-65535): {port}")
    return (host, port)


def is_port_open(host: str, port: int, timeout: float = 0.5) -> bool:
    """Return True if a TCP connection succeeds to (host, port)."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _can_bind(host: str, port: int) -> bool:
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 0)
        try:
            sock.bind((host, port))
            return True
        except OSError:
            return False


def find_free_ports(
    start: int = 3000,
    count: int = 1,
    host: str = "127.0.0.1",
    max_port: int = 65535,
) -> list[int]:
    """Return `count` available TCP ports starting at `start`."""
    if count <= 0:
        raise ValueError("count must be >= 1")
    if start < 1 or start > max_port or max_port > 65535:
        raise ValueError("start and max_port must be within 1..65535")
    found: list[int] = []
    for port in range(start, max_port + 1):
        if _can_bind(host, port):
            found.append(port)
            if len(found) == count:
                return found
    raise RuntimeError(f"Could not find {count} free port(s) in range {start}-{max_port}")


def wait_for_port(
    host: str,
    port: int,
    timeout: float = 30.0,
    interval: float = 0.2,
) -> tuple[bool, float]:
    """Poll until TCP (host, port) accepts connections or timeout expires."""
    started = time.monotonic()
    deadline = started + max(0.0, timeout)
    while True:
        remaining = deadline - time.monotonic()
        probe_timeout = max(0.05, min(0.5, remaining if remaining > 0 else 0.05))
        if is_port_open(host, port, timeout=probe_timeout):
            return (True, time.monotonic() - started)
        if time.monotonic() >= deadline:
            return (False, time.monotonic() - started)
        time.sleep(max(0.01, min(interval, max(0.01, deadline - time.monotonic()))))
