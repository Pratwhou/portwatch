import json
import subprocess
from unittest.mock import patch

from portwatch.docker import annotate_docker, parse_docker_ports
from portwatch.models import PortEntry


def test_published_endpoints_only_with_ipv4_ipv6_and_protocol():
    output = json.dumps({"Names": "api-db", "Ports": "0.0.0.0:5432->5432/tcp, [::]:5432->5432/tcp, 127.0.0.1:5353->53/udp, 80/tcp"})
    assert parse_docker_ports(output) == {("tcp", "0.0.0.0", 5432): ["api-db"], ("tcp", "::", 5432): ["api-db"], ("udp", "127.0.0.1", 5353): ["api-db"]}
    assert parse_docker_ports('broken\n{}\n[]') == {}


def test_exact_endpoint_annotation_preserves_entry_and_other_ports():
    entry = PortEntry("tcp", "0.0.0.0", 5432, 123, "docker-proxy")
    other = PortEntry("udp", "0.0.0.0", 5432, 124, "other")
    result = subprocess.CompletedProcess([], 0, json.dumps({"Names": "api-db", "Ports": "0.0.0.0:5432->5432/tcp"}), "")
    with patch("portwatch.docker.subprocess.run", return_value=result):
        annotated = annotate_docker([entry, other])
    assert annotated[0].process_name == "docker-proxy (api-db)"
    assert annotated[0].pid == entry.pid
    assert entry.process_name == "docker-proxy"
    assert annotated[1] == other


def test_optional_docker_gracefully_noops():
    entries = [PortEntry("tcp", "127.0.0.1", 3000, 123, "node")]
    for failure in [FileNotFoundError(), subprocess.TimeoutExpired("docker", 2)]:
        with patch("portwatch.docker.subprocess.run", side_effect=failure):
            assert annotate_docker(entries) == entries
    with patch("portwatch.docker.subprocess.run", return_value=subprocess.CompletedProcess([], 1, "", "daemon stopped")):
        assert annotate_docker(entries) == entries


def test_cli_flag_is_opt_in(capsys):
    from portwatch.cli import main
    with patch("portwatch.cli.list_listening_ports", return_value=[]), patch("portwatch.cli.annotate_docker", return_value=[]) as annotate:
        assert main(["list"]) == 0
        annotate.assert_not_called()
        assert main(["find", "3000", "--docker"]) == 1
        annotate.assert_called_once_with([])
