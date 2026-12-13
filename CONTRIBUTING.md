# Contributing to pgpy-sequoia

Thank you for your interest in contributing to `pgpy-sequoia`.

## Design Principle

`pgpy-sequoia` is a thin compatibility adapter over `pysequoia` (Sequoia PGP).
- Only `src/pgpy/_engine.py` may import `pysequoia`.
- All cryptography, packet parsing, and validation must remain in Sequoia.
- Do not copy code from PGPy; base compatibility behavior on public PGPy
  documentation and differential testing against the oracle environments.
- Never print, emit warnings, or configure `logging` at import time.
- Never include passphrases or secret key material in exceptions or logs.

## Development Setup

```bash
uv venv .venv --python 3.13
uv pip install --python .venv/Scripts/python.exe -e ".[dev]"
```

Run checks before opening a pull request:

```bash
ruff check src tests
mypy src
pytest --cov=pgpy
python -m build
twine check dist/*
check-wheel-contents dist/*.whl
```

## Differential Oracle Setup

Differential tests compare `pgpy-sequoia` against real `PGPy==0.6.0` (Python 3.12)
and `pgpy13` (Python 3.13) using `scripts/setup_oracle.py`.
