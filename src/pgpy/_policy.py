"""Policy configuration and explicit legacy opt-in controls.

By default pgpy-sequoia uses Sequoia's built-in strict cryptographic policy,
which enforces self-signatures, key flags, expiration, revocation, and rejects
legacy weak algorithms such as SHA-1 and RSA-1024.

Callers needing compatibility with legacy SHA-1 or RSA-1024 material can
explicitly opt in via ``set_policy(legacy_algorithms=True)`` or
``with policy_context(legacy_algorithms=True):``. Revoked and expired keys
remain rejected by Sequoia's semantic checks regardless of algorithm policy.

This module intentionally does not import pysequoia directly; the policy
descriptor is translated inside ``_engine.py``.
"""

from __future__ import annotations

import contextlib
import contextvars
import os
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from .errors import PGPInputError, PGPInputTypeError


@dataclass(frozen=True)
class PolicyConfig:
    """Immutable descriptor of the active cryptographic policy mode."""

    mode: str = "default"  # "default" | "legacy_algorithms" | "config_file"
    config_path: str | None = None


_DEFAULT_POLICY = PolicyConfig(mode="default", config_path=None)
_GLOBAL_POLICY: PolicyConfig | None = None
_CONTEXT_POLICY: contextvars.ContextVar[PolicyConfig | None] = contextvars.ContextVar(
    "pgpy_policy_config", default=None
)

LEGACY_ALGORITHMS_TOML = """\
[hash_algorithms]
sha1.collision_resistance = "always"
sha1.second_preimage_resistance = "always"

[asymmetric_algorithms]
rsa1024 = "always"
"""


def get_policy_config() -> PolicyConfig:
    """Return the active PolicyConfig (context override > global > env > default)."""
    ctx = _CONTEXT_POLICY.get()
    if ctx is not None:
        return ctx
    if _GLOBAL_POLICY is not None:
        return _GLOBAL_POLICY
    env_path = os.environ.get("PGPY_SEQUOIA_POLICY")
    if env_path:
        return PolicyConfig(mode="config_file", config_path=env_path)
    return _DEFAULT_POLICY


def _resolve_config(
    *,
    legacy_algorithms: bool = False,
    config_file: str | os.PathLike[str] | None = None,
) -> PolicyConfig:
    if config_file is not None and legacy_algorithms:
        raise PGPInputError("Pass either legacy_algorithms=True or config_file, not both")
    if config_file is not None:
        if not isinstance(config_file, (str, os.PathLike)):
            raise PGPInputTypeError("config_file must be a path string or PathLike")
        path = str(Path(config_file))
        if not Path(path).is_file():
            raise PGPInputError("Policy configuration file does not exist")
        return PolicyConfig(mode="config_file", config_path=path)
    if legacy_algorithms:
        return PolicyConfig(mode="legacy_algorithms", config_path=None)
    return _DEFAULT_POLICY


def set_policy(
    *,
    legacy_algorithms: bool = False,
    config_file: str | os.PathLike[str] | None = None,
) -> PolicyConfig:
    """Configure the process-wide cryptographic policy for pgpy-sequoia."""
    global _GLOBAL_POLICY
    cfg = _resolve_config(legacy_algorithms=legacy_algorithms, config_file=config_file)
    _GLOBAL_POLICY = cfg
    return cfg


def reset_policy() -> None:
    """Reset the process-wide cryptographic policy to Sequoia's strict default."""
    global _GLOBAL_POLICY
    _GLOBAL_POLICY = None


@contextlib.contextmanager
def policy_context(
    *,
    legacy_algorithms: bool = False,
    config_file: str | os.PathLike[str] | None = None,
) -> Iterator[PolicyConfig]:
    """Temporarily override the cryptographic policy within a ``with`` block."""
    cfg = _resolve_config(legacy_algorithms=legacy_algorithms, config_file=config_file)
    token = _CONTEXT_POLICY.set(cfg)
    try:
        yield cfg
    finally:
        _CONTEXT_POLICY.reset(token)
