# portwatch

[![CI](https://github.com/Pratwhou/portwatch/actions/workflows/ci.yml/badge.svg)](https://github.com/Pratwhou/portwatch/actions/workflows/ci.yml)
[![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/Python-%3E%3D3.10-3776AB.svg)](https://www.python.org/)
[![Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](pyproject.toml)

Cross-platform zero-dependency Python CLI to inspect listening ports, stop stuck dev servers safely, pick free local ports, wait for TCP services to come online, and diff port snapshots across Windows, Linux, and macOS.

## Why portwatch?

Every OS uses different, hard-to-remember flags just to answer *"what is sitting on port 3000?"*:
- **Windows:** `netstat -ano | findstr :3000` + `tasklist /FI "PID eq ..."` + `taskkill`
- **Linux:** `ss -lntup` + `grep` + `kill`
- **macOS:** `lsof -nP -iTCP:3000 -sTCP:LISTEN` + `kill`

`portwatch` wraps all three behind one clean interface (`portwatch` or short alias `pw`) with **zero runtime dependencies** and script-friendly `--json` output.

## Installation

```bash
pip install git+https://github.com/Pratwhou/portwatch.git
```

Or for local development:

```bash
git clone https://github.com/Pratwhou/portwatch.git
cd portwatch
pip install -e ".[dev]"
pytest -v
```

## Commands

```bash
# List all listening TCP/UDP ports (highlights wildcard 0.0.0.0 / :: binds)
portwatch list
portwatch list --proto tcp --public-only --json

# Refresh the table every second and mark newly opened (+) and closed (-) ports.
# Press Ctrl+C to stop. Terminals without cursor support print changed snapshots.
portwatch list --watch --interval 1

# Check specific ports or ranges
portwatch find 3000
portwatch find 3000,5173,8000-8010

# Pick free local TCP ports for scripts or CI
portwatch free --start 3000 --count 3 --json

# Stop a stuck dev server (protects system PIDs and supports --dry-run)
portwatch kill 3000 --dry-run
portwatch kill 3000 --yes

# Wait until a database or API port accepts TCP connections
portwatch wait 127.0.0.1:5432 --timeout 30

# Snapshot listening ports and spot what opened/closed later
portwatch diff --save --snapshot before.json
portwatch diff --snapshot before.json
```

## Contributing

Contributions are welcome! See [CONTRIBUTING.md](CONTRIBUTING.md) and open `good first issue` tickets.

## License

GNU AGPLv3 © 2026 Pratwhou — see [LICENSE](LICENSE). Open-source contributions are welcome; derivative works and modified network services must remain open source under AGPLv3.

### Optional Docker names

Use `portwatch list --docker` or `portwatch find 5432 --docker` to append container names for matching published host endpoints. This runs read-only `docker ps` with a two-second timeout. Docker is optional; a missing CLI or unavailable daemon leaves the ordinary result unchanged.
