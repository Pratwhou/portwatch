from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Sequence

from . import __version__
from .docker import annotate_docker
from .models import PortEntry
from .net import find_free_ports, parse_port_spec, parse_target, wait_for_port
from .platform_probe import kill_pid, list_listening_ports
from .snapshot import compute_diff, load_snapshot, save_snapshot


def _use_color() -> bool:
    return bool(sys.stdout.isatty()) and not os.environ.get("NO_COLOR")


def _color(code: str, text: str) -> str:
    return f"\033[{code}m{text}\033[0m" if _use_color() else text


def _format_table(entries: list[PortEntry]) -> str:
    if not entries:
        return "No listening ports found."
    rows = [
        (
            e.protocol.upper(),
            f"{e.local_address}:{e.port}",
            str(e.pid) if e.pid is not None else "-",
            e.process_name,
            "PUBLIC" if e.is_public_bind else "LOCAL",
        )
        for e in entries
    ]
    headers = ("PROTO", "ADDRESS", "PID", "PROCESS", "BIND")
    widths = [max(len(headers[i]), *(len(r[i]) for r in rows)) for i in range(5)]
    lines = ["  ".join(headers[i].ljust(widths[i]) for i in range(5))]
    lines.append("  ".join("-" * w for w in widths))
    for r in rows:
        bind = _color("33", r[4].ljust(widths[4])) if r[4] == "PUBLIC" else _color("32", r[4].ljust(widths[4]))
        lines.append(
            f"{r[0].ljust(widths[0])}  {r[1].ljust(widths[1])}  {r[2].ljust(widths[2])}  {r[3].ljust(widths[3])}  {bind}"
        )
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="portwatch",
        description="Cross-platform zero-dependency CLI to inspect ports, kill stuck servers, find free ports, and wait for TCP readiness.",
    )
    parser.add_argument("--version", "-v", action="version", version=f"portwatch {__version__}")
    sub = parser.add_subparsers(dest="command")

    p_list = sub.add_parser("list", help="List listening TCP/UDP ports")
    p_list.add_argument("--proto", choices=("tcp", "udp", "all"), default="all")
    p_list.add_argument("--public-only", action="store_true", help="Show only wildcard (0.0.0.0 / ::) binds")
    p_list.add_argument("--docker", action="store_true", help="Annotate published Docker ports when available")
    p_list.add_argument("--json", action="store_true", help="Emit JSON output")

    p_find = sub.add_parser("find", help="Find processes listening on specific port(s) or range")
    p_find.add_argument("spec", help="Port, comma list, or range (e.g. 3000, 3000,5173, 8000-8010)")
    p_find.add_argument("--proto", choices=("tcp", "udp", "all"), default="all")
    p_find.add_argument("--docker", action="store_true", help="Annotate published Docker ports when available")
    p_find.add_argument("--json", action="store_true")

    p_free = sub.add_parser("free", help="Find available local TCP port(s)")
    p_free.add_argument("--start", type=int, default=3000)
    p_free.add_argument("--count", type=int, default=1)
    p_free.add_argument("--host", default="127.0.0.1")
    p_free.add_argument("--json", action="store_true")

    p_kill = sub.add_parser("kill", help="Stop process(es) listening on a port")
    p_kill.add_argument("port", type=int)
    p_kill.add_argument("--proto", choices=("tcp", "udp", "all"), default="tcp")
    p_kill.add_argument("--yes", "-y", action="store_true", help="Confirm termination without prompt")
    p_kill.add_argument("--force", "-f", action="store_true", help="Force kill (SIGKILL / /F)")
    p_kill.add_argument("--dry-run", action="store_true", help="Show what would be killed without stopping anything")
    p_kill.add_argument("--json", action="store_true")

    p_wait = sub.add_parser("wait", help="Wait until a TCP port accepts connections")
    p_wait.add_argument("target", help="Port (e.g. 5432) or host:port (e.g. 127.0.0.1:5432)")
    p_wait.add_argument("--timeout", type=float, default=30.0)
    p_wait.add_argument("--interval", type=float, default=0.2)
    p_wait.add_argument("--json", action="store_true")

    p_diff = sub.add_parser("diff", help="Compare current ports against a saved snapshot JSON file")
    p_diff.add_argument("--snapshot", default=".portwatch.snapshot.json")
    p_diff.add_argument("--save", action="store_true", help="Save current listening ports as the baseline snapshot")
    p_diff.add_argument("--proto", choices=("tcp", "udp", "all"), default="all")
    p_diff.add_argument("--json", action="store_true")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return 0

    try:
        if args.command == "list":
            entries = list_listening_ports(proto=args.proto)
            if args.docker:
                entries = annotate_docker(entries)
            if args.public_only:
                entries = [e for e in entries if e.is_public_bind]
            if args.json:
                print(json.dumps([e.to_dict() for e in entries], indent=2))
            else:
                print(_format_table(entries))
            return 0

        if args.command == "find":
            wanted = set(parse_port_spec(args.spec))
            entries = [e for e in list_listening_ports(proto=args.proto) if e.port in wanted]
            if args.docker:
                entries = annotate_docker(entries)
            if args.json:
                print(json.dumps([e.to_dict() for e in entries], indent=2))
            else:
                print(_format_table(entries))
            return 0 if entries else 1

        if args.command == "free":
            ports = find_free_ports(start=args.start, count=args.count, host=args.host)
            if args.json:
                print(json.dumps({"host": args.host, "ports": ports}, indent=2))
            else:
                for p in ports:
                    print(p)
            return 0

        if args.command == "kill":
            entries = [e for e in list_listening_ports(proto=args.proto) if e.port == args.port]
            pids = sorted({e.pid for e in entries if e.pid is not None})
            if not pids:
                msg = f"No process found listening on port {args.port}."
                print(json.dumps({"ok": False, "message": msg}) if args.json else msg)
                return 1
            if not args.yes and not args.dry_run:
                names = ", ".join(f"{e.process_name}(PID {e.pid})" for e in entries if e.pid is not None)
                reply = input(f"Terminate {names} on port {args.port}? [y/N]: ").strip().lower()
                if reply not in {"y", "yes"}:
                    print("Aborted.")
                    return 1
            results = []
            all_ok = True
            for pid in pids:
                ok, msg = kill_pid(pid, force=args.force, dry_run=args.dry_run)
                results.append({"pid": pid, "ok": ok, "message": msg})
                if not ok:
                    all_ok = False
            if args.json:
                print(json.dumps({"ok": all_ok, "results": results}, indent=2))
            else:
                for r in results:
                    print(r["message"])
            return 0 if all_ok else 1

        if args.command == "wait":
            host, port = parse_target(args.target)
            ok, elapsed = wait_for_port(host, port, timeout=args.timeout, interval=args.interval)
            if args.json:
                print(json.dumps({"ok": ok, "host": host, "port": port, "elapsed_s": round(elapsed, 3)}, indent=2))
            elif ok:
                print(f"Ready: {host}:{port} accepted connection in {elapsed:.2f}s.")
            else:
                print(f"Timeout: {host}:{port} not reachable after {elapsed:.2f}s.", file=sys.stderr)
            return 0 if ok else 1

        if args.command == "diff":
            current = list_listening_ports(proto=args.proto)
            if args.save:
                save_snapshot(args.snapshot, current)
                print(f"Saved {len(current)} listening port(s) to {args.snapshot}.")
                return 0
            before = load_snapshot(args.snapshot)
            diff = compute_diff(before, current)
            if args.json:
                print(json.dumps(diff.to_dict(), indent=2))
            elif diff.is_empty():
                print("No port changes since snapshot.")
            else:
                for e in diff.opened:
                    print(_color("32", f"+ {e.protocol.upper()} {e.local_address}:{e.port} ({e.process_name}, PID {e.pid})"))
                for e in diff.closed:
                    print(_color("31", f"- {e.protocol.upper()} {e.local_address}:{e.port} ({e.process_name}, PID {e.pid})"))
                for b, a in diff.changed:
                    print(_color("33", f"~ {a.protocol.upper()} {a.local_address}:{a.port}: {b.process_name}({b.pid}) -> {a.process_name}({a.pid})"))
            return 0 if diff.is_empty() else 1

        parser.error(f"Unknown command: {args.command}")
        return 2
    except (ValueError, RuntimeError, FileNotFoundError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
