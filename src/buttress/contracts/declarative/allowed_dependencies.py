"""Evaluator for the ``allowed_dependencies`` declarative capability."""

from __future__ import annotations

from typing import TYPE_CHECKING

from buttress.contracts.base import (
    expand_module_patterns,
    matches_any_ignore_rule,
)
from buttress.contracts.declarative._helpers import matches_pattern
from buttress.domain.finding import Finding, compute_finding_fingerprint
from buttress.domain.graph import DependencyGraph

if TYPE_CHECKING:
    from buttress.contracts.declarative import DeclarativeContract


def evaluate_allowed(
    contract: "DeclarativeContract",
    graph: DependencyGraph,
) -> list[Finding]:
    """Evaluate the allowed_dependencies capability against the project graph."""
    findings: list[Finding] = []
    all_nodes = set(graph.nodes)
    sources = expand_module_patterns(contract.source_modules, all_nodes, as_packages=contract.as_packages)
    allowed = expand_module_patterns(contract.allowed_targets, all_nodes, as_packages=contract.as_packages)

    for src in sorted(sources):
        for tgt in sorted(graph.direct_dependencies(src)):
            if src == tgt or tgt in sources:
                continue
            is_allowed = (
                tgt in allowed
                or any(
                    matches_pattern(tgt, pat, contract.as_packages)
                    for pat in contract.allowed_targets
                )
            )
            if is_allowed:
                continue
            if matches_any_ignore_rule(src, tgt, contract.ignore_rules):
                continue

            edge = graph.get_edge(src, tgt)
            loc = edge.sites[0].location if edge and edge.sites else None
            fp = compute_finding_fingerprint(
                rule_name=contract.name,
                contract_type=contract.contract_type,
                source_module=src,
                target_module=tgt,
                relative_file_path=loc.file_path.as_posix() if loc else None,
            )
            findings.append(
                Finding(
                    id=f"disallowed_{src}_{tgt}",
                    rule_name=contract.name,
                    contract_type=contract.contract_type,
                    severity=contract.severity,
                    message=f"Declarative contract violation: module '{src}' imports '{tgt}' which is not in allowed target set.",
                    import_chain=(src, tgt),
                    location=loc,
                    guidance=contract.guidance or f"Module '{src}' is only permitted to depend on: {', '.join(sorted(contract.allowed_targets))}.",
                    rationale=contract.rationale,
                    team_owner=contract.team_owner,
                    fingerprint=fp,
                    details={
                        "capability": contract.capability,
                        "violation_type": "disallowed_dependency",
                        "source": src,
                        "target": tgt,
                        "allowed_targets": list(contract.allowed_targets),
                    },
                )
            )
    return findings
