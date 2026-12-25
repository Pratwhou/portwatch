from __future__ import annotations

from portwatch.parsers import (
    parse_lsof_macos,
    parse_netstat_windows,
    parse_ss_linux,
    parse_tasklist_csv,
    split_host_port,
)


def test_split_host_port_variants() -> None:
    assert split_host_port("127.0.0.1:3000") == ("127.0.0.1", 3000)
    assert split_host_port("0.0.0.0:8080") == ("0.0.0.0", 8080)
    assert split_host_port("[::1]:5432") == ("::1", 5432)
    assert split_host_port("[::]:80") == ("::", 80)
    assert split_host_port("*:5173") == ("*", 5173)
    assert split_host_port("[fe80::1%eth0]:9000") == ("fe80::1", 9000)
    assert split_host_port("*:*") is None
    assert split_host_port("not-valid") is None


def test_parse_netstat_windows_and_tasklist() -> None:
    tasklist = '"node.exe","1234","Console","1","45,000 K"\n"python.exe","5678","Console","1","22,000 K"\n'
    names = parse_tasklist_csv(tasklist)
    assert names == {1234: "node.exe", 5678: "python.exe"}

    sample = """
Active Connections

  Proto  Local Address          Foreign Address        State           PID
  TCP    0.0.0.0:3000           0.0.0.0:0              LISTENING       1234
  TCP    127.0.0.1:5432         127.0.0.1:60123        ESTABLISHED     9999
  TCP    [::1]:8000             [::]:0                 LISTENING       5678
  UDP    0.0.0.0:5353           *:*                                    1234
"""
    entries = parse_netstat_windows(sample, pid_names=names, proto="all")
    assert len(entries) == 3
    by_port = {e.port: e for e in entries}
    assert by_port[3000].process_name == "node.exe"
    assert by_port[3000].is_public_bind is True
    assert by_port[8000].process_name == "python.exe"
    assert by_port[8000].is_public_bind is False
    assert by_port[5353].protocol == "udp"

    tcp_only = parse_netstat_windows(sample, pid_names=names, proto="tcp")
    assert [e.port for e in tcp_only] == [3000, 8000]


def test_parse_ss_linux() -> None:
    sample = """
tcp LISTEN 0 511 0.0.0.0:3000 0.0.0.0:* users:(("node",pid=4123,fd=21))
tcp LISTEN 0 128 [::1]:5432 [::]:* users:(("postgres",pid=901,fd=7))
udp UNCONN 0 0 127.0.0.1:8125 0.0.0.0:* users:(("statsd",pid=2222,fd=3))
"""
    entries = parse_ss_linux(sample, proto="all")
    assert [e.port for e in entries] == [3000, 5432, 8125]
    assert entries[0].process_name == "node"
    assert entries[0].pid == 4123
    assert entries[0].is_public_bind is True
    assert entries[1].is_public_bind is False
    assert entries[2].protocol == "udp"


def test_parse_lsof_macos() -> None:
    sample = """
COMMAND   PID USER   FD   TYPE DEVICE SIZE/OFF NODE NAME
node    20101 user   23u  IPv4 0x1234      0t0  TCP *:3000 (LISTEN)
python3 20202 user    8u  IPv6 0x5678      0t0  TCP [::1]:8000 (LISTEN)
node    20101 user   24u  IPv4 0x9999      0t0  TCP 127.0.0.1:3000->127.0.0.1:54000 (ESTABLISHED)
"""
    entries = parse_lsof_macos(sample, proto="tcp")
    assert len(entries) == 2
    assert entries[0].port == 3000
    assert entries[0].is_public_bind is True
    assert entries[1].port == 8000
    assert entries[1].process_name == "python3"
