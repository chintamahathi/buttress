"""Evaluator for the ``restricted_imports`` declarative capability."""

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


def evaluate_restricted_imports(
    contract: "DeclarativeContract",
    graph: DependencyGraph,
) -> list[Finding]:
    """Evaluate the restricted_imports capability against the project graph."""
    findings: list[Finding] = []
    all_nodes = set(graph.nodes)
    importers = expand_module_patterns(contract.allowed_importers, all_nodes, as_packages=contract.as_packages)
    restricted = expand_module_patterns(contract.restricted_targets, all_nodes, as_packages=contract.as_packages)
    restricted_groups = [
        expand_module_patterns((pat,), all_nodes, as_packages=contract.as_packages)
        for pat in contract.restricted_targets
    ]

    for src in sorted(all_nodes):
        is_importer_exempt = src in importers or any(
            matches_pattern(src, pat, contract.as_packages)
            for pat in contract.allowed_importers
        )
        if is_importer_exempt:
            continue
        for tgt in sorted(graph.direct_dependencies(src)):
            is_internal = any(src in group and tgt in group for group in restricted_groups)
            if is_internal:
                continue
            is_restricted = tgt in restricted or any(
                matches_pattern(tgt, pat, contract.as_packages)
                for pat in contract.restricted_targets
            )
            if is_restricted:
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
                        id=f"restricted_{src}_{tgt}",
                        rule_name=contract.name,
                        contract_type=contract.contract_type,
                        severity=contract.severity,
                        message=f"Declarative contract violation: module '{src}' imports restricted target '{tgt}'.",
                        import_chain=(src, tgt),
                        location=loc,
                        guidance=contract.guidance or f"Target '{tgt}' is restricted. Only allowed importers: {', '.join(sorted(contract.allowed_importers))}.",
                        rationale=contract.rationale,
                        team_owner=contract.team_owner,
                        fingerprint=fp,
                        details={
                            "capability": contract.capability,
                            "violation_type": "restricted_import",
                            "source": src,
                            "target": tgt,
                            "restricted_targets": list(contract.restricted_targets),
                            "allowed_importers": list(contract.allowed_importers),
                        },
                    )
                )
    return findings
