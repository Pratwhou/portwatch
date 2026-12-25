from __future__ import annotations

import os
import platform
import shutil
import signal
import subprocess
import time

from .models import PortEntry
from .parsers import (
    parse_lsof_macos,
    parse_netstat_windows,
    parse_ss_linux,
    parse_tasklist_csv,
)


def _run_cmd(args: list[str]) -> str:
    try:
        proc = subprocess.run(
            args,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            check=False,
        )
        return proc.stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def _read_linux_proc_fallback(proto: str = "all") -> list[PortEntry]:
    """Minimal /proc/net/tcp & udp fallback when `ss` is unavailable."""
    entries: list[PortEntry] = []
    targets: list[tuple[str, str]] = []
    if proto in {"all", "tcp"}:
        targets.extend([("tcp", "/proc/net/tcp"), ("tcp", "/proc/net/tcp6")])
    if proto in {"all", "udp"}:
        targets.extend([("udp", "/proc/net/udp"), ("udp", "/proc/net/udp6")])

    for p, proc_path in targets:
        if not os.path.exists(proc_path):
            continue
        try:
            with open(proc_path, encoding="utf-8") as fh:
                lines = fh.readlines()[1:]
        except OSError:
            continue

        is_v6 = proc_path.endswith("6")
        for line in lines:
            cols = line.split()
            if len(cols) < 4:
                continue
            local_hex, state_hex = cols[1], cols[3]
            if p == "tcp" and state_hex != "0A":
                continue
            if ":" not in local_hex:
                continue
            ip_hex, port_hex = local_hex.split(":", 1)
            port = int(port_hex, 16)
            if not is_v6 and len(ip_hex) == 8:
                octets = [str(int(ip_hex[i : i + 2], 16)) for i in (6, 4, 2, 0)]
                host = ".".join(octets)
            else:
                host = "::" if set(ip_hex) == {"0"} else "::1"
            entries.append(
                PortEntry(
                    protocol=p,
                    local_address=host,
                    port=port,
                    pid=None,
                    process_name="unknown",
                    state="LISTEN",
                )
            )
    return sorted(entries, key=lambda e: (e.port, e.protocol, e.local_address))


def list_listening_ports(proto: str = "all") -> list[PortEntry]:
    system = platform.system().lower()
    if system == "windows":
        netstat_out = _run_cmd(["netstat", "-ano"])
        tasklist_out = _run_cmd(["tasklist", "/FO", "CSV", "/NH"])
        pid_names = parse_tasklist_csv(tasklist_out)
        return parse_netstat_windows(netstat_out, pid_names=pid_names, proto=proto)

    if system == "darwin":
        if shutil.which("lsof"):
            out = _run_cmd(["lsof", "-nP", "-iTCP", "-sTCP:LISTEN"])
            if proto in {"all", "udp"}:
                out += "\n" + _run_cmd(["lsof", "-nP", "-iUDP"])
            return parse_lsof_macos(out, proto=proto)
        return []

    # Linux / other POSIX
    if shutil.which("ss"):
        out = _run_cmd(["ss", "-H", "-lntup"])
        return parse_ss_linux(out, proto=proto)
    if shutil.which("lsof"):
        out = _run_cmd(["lsof", "-nP", "-iTCP", "-sTCP:LISTEN"])
        if proto in {"all", "udp"}:
            out += "\n" + _run_cmd(["lsof", "-nP", "-iUDP"])
        return parse_lsof_macos(out, proto=proto)
    return _read_linux_proc_fallback(proto=proto)


def is_protected_pid(pid: int) -> bool:
    system = platform.system().lower()
    if system == "windows":
        return pid <= 4
    return pid <= 1


def kill_pid(pid: int, force: bool = False, dry_run: bool = False) -> tuple[bool, str]:
    if pid <= 0 or is_protected_pid(pid):
        return (False, f"Refusing to terminate protected system PID {pid}.")

    if dry_run:
        mode = "force-kill" if force else "terminate"
        return (True, f"[dry-run] Would {mode} PID {pid}.")

    system = platform.system().lower()
    if system == "windows":
        args = ["taskkill", "/PID", str(pid), "/T"]
        if force:
            args.append("/F")
        proc = subprocess.run(
            args,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        if proc.returncode == 0:
            return (True, f"Terminated PID {pid}.")
        detail = (proc.stderr or proc.stdout).strip()
        return (False, f"Failed to terminate PID {pid}: {detail or 'unknown error'}")

    sig = signal.SIGKILL if force else signal.SIGTERM
    try:
        os.kill(pid, sig)
        if not force:
            # Give graceful termination a short window before reporting.
            time.sleep(0.15)
        return (True, f"Sent {sig.name} to PID {pid}.")
    except ProcessLookupError:
        return (False, f"PID {pid} is no longer running.")
    except PermissionError:
        return (False, f"Permission denied terminating PID {pid}.")
