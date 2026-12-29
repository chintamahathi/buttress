"""Shared helpers for declarative contract evaluators."""

from __future__ import annotations

import fnmatch


def matches_pattern(mod: str, pat: str, as_packages: bool) -> bool:
    """Check if module matches pattern, supporting exact match, fnmatch glob, or package hierarchy."""
    clean_pat = pat.strip()
    if mod == clean_pat or fnmatch.fnmatch(mod, clean_pat):
        return True
    if as_packages:
        if mod.startswith(f"{clean_pat}."):
            return True
        if clean_pat.endswith(".*"):
            root = clean_pat[:-2]
            if mod == root or mod.startswith(f"{root}."):
                return True
    return False
