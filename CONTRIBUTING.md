# Contributing to portwatch

Thanks for contributing to **portwatch**!

## Setup

```bash
pip install -e ".[dev]"
pytest -v
```

## Guidelines

1. Keep zero runtime dependencies (Python standard library only).
2. Add sample-output unit tests in `tests/test_parsers.py` whenever changing OS parsers.
3. Preserve cross-platform behavior across Windows (`netstat`/`tasklist`), Linux (`ss`/`/proc`), and macOS (`lsof`).
4. Never weaken system-PID protection in `platform_probe.is_protected_pid`.
