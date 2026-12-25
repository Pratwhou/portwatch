"""portwatch — cross-platform zero-dependency port inspector and dev helper."""

from .models import PortDiff, PortEntry
from .net import find_free_ports, is_port_open, parse_port_spec, wait_for_port
from .parsers import parse_lsof_macos, parse_netstat_windows, parse_ss_linux, split_host_port
from .snapshot import compute_diff, load_snapshot, save_snapshot

__version__ = "1.0.0"

__all__ = [
    "__version__",
    "PortEntry",
    "PortDiff",
    "split_host_port",
    "parse_netstat_windows",
    "parse_ss_linux",
    "parse_lsof_macos",
    "is_port_open",
    "find_free_ports",
    "wait_for_port",
    "parse_port_spec",
    "compute_diff",
    "load_snapshot",
    "save_snapshot",
]
