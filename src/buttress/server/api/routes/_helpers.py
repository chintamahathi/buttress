"""Shared helpers for REST API route registration."""

from __future__ import annotations

from typing import Any


def json_bool(body: dict[str, Any], key: str) -> bool:
    """Validate and coerce a JSON boolean field from a request body."""
    value = body.get(key, False)
    if not isinstance(value, bool):
        raise ValueError(f"'{key}' must be a JSON boolean.")
    return value


def parse_remediation_scope(raw_scope: Any) -> str:
    """Validate and normalize remediation scope strings."""
    if raw_scope is None:
        return "project"
    if not isinstance(raw_scope, str):
        raise ValueError(
            f"Invalid remediation scope type '{type(raw_scope).__name__}'. Expected one of: project, file, contract, violation."
        )
    scope = raw_scope.strip().lower()
    if scope not in ("project", "file", "contract", "violation"):
        raise ValueError(
            f"Invalid remediation scope '{scope}'. Expected one of: project, file, contract, violation."
        )
    return scope
