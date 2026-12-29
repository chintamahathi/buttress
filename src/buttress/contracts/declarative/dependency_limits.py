"""Evaluator for the ``max_dependency_limit`` declarative capability."""

from __future__ import annotations

from typing import TYPE_CHECKING

from buttress.contracts.base import expand_module_patterns
from buttress.domain.finding import Finding, compute_finding_fingerprint
from buttress.domain.graph import DependencyGraph

if TYPE_CHECKING:
    from buttress.contracts.declarative import DeclarativeContract


def evaluate_max_dependencies(
    contract: "DeclarativeContract",
    graph: DependencyGraph,
) -> list[Finding]:
    """Evaluate the max_dependency_limit capability against the project graph."""
    findings: list[Finding] = []
    all_nodes = set(graph.nodes)
    targets = expand_module_patterns(contract.module_patterns, all_nodes, as_packages=True)
    assert contract.max_count is not None

    for mod in sorted(targets):
        efferent = len(graph.direct_dependencies(mod))
        afferent = len(graph.direct_dependents(mod))
        total = efferent + afferent

        count = efferent if contract.metric == "efferent" else (afferent if contract.metric == "afferent" else total)
        if count > contract.max_count:
            # Attempt to extract location from first edge or module file mapping
            loc = None
            direct_deps = sorted(graph.direct_dependencies(mod))
            if direct_deps:
                first_edge = graph.get_edge(mod, direct_deps[0])
                if first_edge and first_edge.sites:
                    loc = first_edge.sites[0].location
            if loc is None:
                loc = graph.get_module_location(mod)

            fp = compute_finding_fingerprint(
                rule_name=contract.name,
                contract_type=contract.contract_type,
                source_module=mod,
                relative_file_path=loc.file_path.as_posix() if loc else None,
            )
            findings.append(
                Finding(
                    id=f"max_deps_{mod}",
                    rule_name=contract.name,
                    contract_type=contract.contract_type,
                    severity=contract.severity,
                    message=f"Declarative contract violation: module '{mod}' has {count} {contract.metric} dependencies, exceeding maximum limit of {contract.max_count}.",
                    import_chain=(mod,),
                    location=loc,
                    guidance=contract.guidance or f"Refactor '{mod}' to reduce its {contract.metric} coupling below {contract.max_count}.",
                    rationale=contract.rationale,
                    team_owner=contract.team_owner,
                    fingerprint=fp,
                    details={
                        "capability": contract.capability,
                        "violation_type": "max_dependencies_exceeded",
                        "module": mod,
                        "metric": contract.metric,
                        "count": count,
                        "max_count": contract.max_count,
                        "targets": direct_deps,
                    },
                )
            )
    return findings
