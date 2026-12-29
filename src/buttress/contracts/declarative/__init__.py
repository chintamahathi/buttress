"""Generic Declarative Custom Contract Evaluator.

Allows architects and developers to author, configure, and enforce architectural
contracts declaratively via buttress.toml or the Web UI without writing Python plugins.

This package is the compatibility facade for ``buttress.contracts.declarative``:
:class:`DeclarativeCapability` and :class:`DeclarativeContract` remain importable
from this path while the per-capability evaluation logic lives in focused modules
below (see :mod:`buttress.contracts.declarative.forbidden_dependencies`, etc.).
"""

from __future__ import annotations

import re
import time
from enum import Enum
from typing import Any, Optional, Sequence

from buttress.contracts.base import (
    IgnoreRule,
    create_unmatched_ignore_findings,
)
from buttress.contracts.declarative import (
    allowed_dependencies as _allowed_dependencies,
)
from buttress.contracts.declarative import (
    dependency_limits as _dependency_limits,
)
from buttress.contracts.declarative import (
    forbidden_dependencies as _forbidden_dependencies,
)
from buttress.contracts.declarative import (
    module_ownership as _module_ownership,
)
from buttress.contracts.declarative import (
    naming_conventions as _naming_conventions,
)
from buttress.contracts.declarative import (
    restricted_imports as _restricted_imports,
)
from buttress.domain.contract import BaseContract, ContractResult
from buttress.domain.finding import Severity
from buttress.domain.graph import DependencyGraph


class DeclarativeCapability(str, Enum):
    """Supported declarative rule capabilities."""

    FORBIDDEN_DEPENDENCIES = "forbidden_dependencies"
    ALLOWED_DEPENDENCIES = "allowed_dependencies"
    MAX_DEPENDENCY_LIMIT = "max_dependency_limit"
    NAMING_CONVENTION = "naming_convention"
    MODULE_OWNERSHIP = "module_ownership"
    RESTRICTED_IMPORTS = "restricted_imports"


class DeclarativeContract(BaseContract):
    """Generic declarative architectural contract supporting diverse safe rule capabilities."""

    def __init__(
        self,
        name: str,
        *,
        contract_type: str = "custom",
        capability: str = DeclarativeCapability.FORBIDDEN_DEPENDENCIES.value,
        severity: Severity = Severity.ERROR,
        guidance: Optional[str] = None,
        rationale: Optional[str] = None,
        team_owner: Optional[str] = None,
        ignore_imports: Optional[Sequence[str]] = None,
        unmatched_ignore_severity: Severity = Severity.WARNING,
        # Capability: forbidden_dependencies
        source_pattern: Optional[str | Sequence[str]] = None,
        forbidden_pattern: Optional[str | Sequence[str]] = None,
        source_modules: Optional[Sequence[str]] = None,
        forbidden_modules: Optional[Sequence[str]] = None,
        allow_indirect: bool = False,
        as_packages: bool = True,
        exceptions: Optional[Sequence[str]] = None,
        # Capability: allowed_dependencies
        allowed_targets: Optional[Sequence[str]] = None,
        # Capability: max_dependency_limit
        module_pattern: Optional[str | Sequence[str]] = None,
        metric: Optional[str] = "efferent",  # "efferent", "afferent", "total"
        max_count: Optional[int] = None,
        # Capability: naming_convention
        required_prefix: Optional[str] = None,
        required_suffix: Optional[str] = None,
        regex_pattern: Optional[str] = None,
        match_target: Optional[str] = None,
        match_full_path: bool = False,
        # Capability: module_ownership
        ownership_map: Optional[dict[str, str]] = None,
        disallow_cross_boundary: bool = True,
        allowed_cross_boundary: Optional[Sequence[str | dict[str, str]]] = None,
        # Capability: restricted_imports
        restricted_targets: Optional[Sequence[str]] = None,
        allowed_importers: Optional[Sequence[str]] = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(
            name,
            contract_type=contract_type or "custom",
            severity=severity,
            guidance=guidance,
            rationale=rationale,
            team_owner=team_owner,
        )
        self.capability = (capability or DeclarativeCapability.FORBIDDEN_DEPENDENCIES.value).strip().lower()
        self.ignore_rules = [IgnoreRule(r) for r in (ignore_imports or [])]
        self.unmatched_ignore_severity = unmatched_ignore_severity

        # Normalize sources
        raw_sources = source_modules if source_modules is not None else (source_pattern if source_pattern is not None else kwargs.get("sources"))
        if isinstance(raw_sources, str):
            self.source_modules = tuple(s.strip() for s in re.split(r"[\n,]", raw_sources) if s.strip())
        elif raw_sources:
            self.source_modules = tuple(raw_sources)
        else:
            self.source_modules = ("*",)

        # Normalize forbidden targets
        raw_forbidden = forbidden_modules if forbidden_modules is not None else (forbidden_pattern if forbidden_pattern is not None else kwargs.get("forbidden"))
        if isinstance(raw_forbidden, str):
            self.forbidden_modules = tuple(s.strip() for s in re.split(r"[\n,]", raw_forbidden) if s.strip())
        elif raw_forbidden:
            self.forbidden_modules = tuple(raw_forbidden)
        else:
            self.forbidden_modules = ()

        self.allow_indirect = allow_indirect
        self.as_packages = as_packages
        self.exceptions = tuple(exceptions or ())

        # Capability: allowed_dependencies
        raw_allowed = allowed_targets if allowed_targets is not None else kwargs.get("allowed_modules")
        if isinstance(raw_allowed, str):
            self.allowed_targets = tuple(s.strip() for s in re.split(r"[\n,]", raw_allowed) if s.strip())
        elif raw_allowed:
            self.allowed_targets = tuple(raw_allowed)
        else:
            self.allowed_targets = ()

        # Capability: max_dependency_limit & naming_convention
        raw_modules = module_pattern if module_pattern is not None else kwargs.get("modules")
        if isinstance(raw_modules, str):
            self.module_patterns = tuple(s.strip() for s in re.split(r"[\n,]", raw_modules) if s.strip())
        elif raw_modules:
            self.module_patterns = tuple(raw_modules)
        else:
            self.module_patterns = ("*",)

        self.metric = (metric or "efferent").strip().lower()
        self.max_count = int(max_count) if max_count is not None else None

        # Capability: naming_convention
        prefix_val = required_prefix or kwargs.get("prefix")
        suffix_val = required_suffix or kwargs.get("suffix")
        self.required_prefix = prefix_val.strip() if prefix_val else None
        self.required_suffix = suffix_val.strip() if suffix_val else None
        self.regex_pattern = regex_pattern.strip() if regex_pattern else None
        if match_target is not None:
            self.match_target = str(match_target).strip().lower()
        elif match_full_path:
            self.match_target = "full_path"
        else:
            self.match_target = "leaf"

        # Capability: module_ownership
        self.ownership_map = dict(ownership_map or {})
        self.disallow_cross_boundary = disallow_cross_boundary
        self.allowed_cross_boundary = tuple(allowed_cross_boundary or ())

        # Capability: restricted_imports
        raw_restricted = restricted_targets if restricted_targets is not None else kwargs.get("restricted_modules")
        if isinstance(raw_restricted, str):
            self.restricted_targets = tuple(s.strip() for s in re.split(r"[\n,]", raw_restricted) if s.strip())
        elif raw_restricted:
            self.restricted_targets = tuple(raw_restricted)
        else:
            self.restricted_targets = ()

        raw_importers = allowed_importers if allowed_importers is not None else kwargs.get("allowed_clients")
        if isinstance(raw_importers, str):
            self.allowed_importers = tuple(s.strip() for s in re.split(r"[\n,]", raw_importers) if s.strip())
        elif raw_importers:
            self.allowed_importers = tuple(raw_importers)
        else:
            self.allowed_importers = ()

        self.extra_kwargs = kwargs
        self.validate_definition()

    def validate_definition(self) -> None:
        """Validate declarative parameters to reject invalid definitions upfront."""
        valid_caps = {c.value for c in DeclarativeCapability}
        if self.capability not in valid_caps:
            raise ValueError(
                f"Declarative contract '{self.name}' specifies unsupported capability '{self.capability}'. "
                f"Must be one of: {', '.join(sorted(valid_caps))}."
            )

        if self.capability == DeclarativeCapability.FORBIDDEN_DEPENDENCIES.value:
            if not self.forbidden_modules:
                raise ValueError(
                    f"Declarative contract '{self.name}' (forbidden_dependencies) requires 'forbidden_pattern' or 'forbidden_modules'."
                )
        elif self.capability == DeclarativeCapability.ALLOWED_DEPENDENCIES.value:
            if not self.allowed_targets:
                raise ValueError(
                    f"Declarative contract '{self.name}' (allowed_dependencies) requires non-empty 'allowed_targets'."
                )
        elif self.capability == DeclarativeCapability.MAX_DEPENDENCY_LIMIT.value:
            if self.max_count is None or self.max_count < 0:
                raise ValueError(
                    f"Declarative contract '{self.name}' (max_dependency_limit) requires a non-negative integer 'max_count'."
                )
            if self.metric not in ("efferent", "afferent", "total"):
                raise ValueError(
                    f"Declarative contract '{self.name}' (max_dependency_limit) invalid metric '{self.metric}'. Must be 'efferent', 'afferent', or 'total'."
                )
        elif self.capability == DeclarativeCapability.NAMING_CONVENTION.value:
            if not self.required_prefix and not self.required_suffix and not self.regex_pattern:
                raise ValueError(
                    f"Declarative contract '{self.name}' (naming_convention) requires at least one of 'required_prefix', 'required_suffix', or 'regex_pattern'."
                )
            if self.match_target not in ("leaf", "full_path"):
                raise ValueError(
                    f"Declarative contract '{self.name}' invalid match_target '{self.match_target}'. Must be 'leaf' or 'full_path'."
                )
            if self.regex_pattern:
                try:
                    re.compile(self.regex_pattern)
                except re.error as exc:
                    raise ValueError(f"Declarative contract '{self.name}' invalid regex '{self.regex_pattern}': {exc}") from exc
        elif self.capability == DeclarativeCapability.MODULE_OWNERSHIP.value:
            if not self.ownership_map:
                raise ValueError(
                    f"Declarative contract '{self.name}' (module_ownership) requires non-empty 'ownership_map' mapping module patterns to owner teams."
                )
        elif self.capability == DeclarativeCapability.RESTRICTED_IMPORTS.value:
            if not self.restricted_targets:
                raise ValueError(
                    f"Declarative contract '{self.name}' (restricted_imports) requires non-empty 'restricted_targets'."
                )

    def evaluate(self, graph: DependencyGraph, context: Any = None) -> ContractResult:
        """Execute declarative contract rule against the project dependency graph."""
        start_time = time.time()
        findings: list[Any] = []
        for rule in self.ignore_rules:
            rule.matched = False

        if self.capability == DeclarativeCapability.FORBIDDEN_DEPENDENCIES.value:
            findings.extend(_forbidden_dependencies.evaluate_forbidden(self, graph))
        elif self.capability == DeclarativeCapability.ALLOWED_DEPENDENCIES.value:
            findings.extend(_allowed_dependencies.evaluate_allowed(self, graph))
        elif self.capability == DeclarativeCapability.MAX_DEPENDENCY_LIMIT.value:
            findings.extend(_dependency_limits.evaluate_max_dependencies(self, graph))
        elif self.capability == DeclarativeCapability.NAMING_CONVENTION.value:
            findings.extend(_naming_conventions.evaluate_naming(self, graph))
        elif self.capability == DeclarativeCapability.MODULE_OWNERSHIP.value:
            findings.extend(_module_ownership.evaluate_ownership(self, graph))
        elif self.capability == DeclarativeCapability.RESTRICTED_IMPORTS.value:
            findings.extend(_restricted_imports.evaluate_restricted_imports(self, graph))

        # Check unmatched ignore expressions
        findings.extend(
            create_unmatched_ignore_findings(
                self.ignore_rules,
                self.name,
                self.contract_type,
                severity=self.unmatched_ignore_severity,
            )
        )

        return ContractResult(
            contract_name=self.name,
            contract_type=self.contract_type,
            passed=len([f for f in findings if f.severity == Severity.ERROR]) == 0,
            findings=tuple(findings),
            execution_time_seconds=time.time() - start_time,
        )

    # -------------------------------------------------------------------------
    # Delegating capability evaluators (logic lives in focused modules).
    # -------------------------------------------------------------------------

    def _eval_forbidden(self, graph: DependencyGraph) -> list[Any]:
        """Evaluate forbidden_dependencies (logic in focused module)."""
        return _forbidden_dependencies.evaluate_forbidden(self, graph)

    def _eval_allowed(self, graph: DependencyGraph) -> list[Any]:
        """Evaluate allowed_dependencies (logic in focused module)."""
        return _allowed_dependencies.evaluate_allowed(self, graph)

    def _eval_max_dependencies(self, graph: DependencyGraph) -> list[Any]:
        """Evaluate max_dependency_limit (logic in focused module)."""
        return _dependency_limits.evaluate_max_dependencies(self, graph)

    def _eval_naming(self, graph: DependencyGraph) -> list[Any]:
        """Evaluate naming_convention (logic in focused module)."""
        return _naming_conventions.evaluate_naming(self, graph)

    def _eval_ownership(self, graph: DependencyGraph) -> list[Any]:
        """Evaluate module_ownership (logic in focused module)."""
        return _module_ownership.evaluate_ownership(self, graph)

    def _eval_restricted_imports(self, graph: DependencyGraph) -> list[Any]:
        """Evaluate restricted_imports (logic in focused module)."""
        return _restricted_imports.evaluate_restricted_imports(self, graph)

    def _is_exception(self, src: str, tgt: str) -> bool:
        """Return True if the pair is exempted via exceptions (logic in focused module)."""
        return _forbidden_dependencies.is_exception(self, src, tgt)


__all__ = [
    "DeclarativeCapability",
    "DeclarativeContract",
]
