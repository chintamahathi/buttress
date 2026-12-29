"""Evaluator for the ``naming_convention`` declarative capability."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

from buttress.contracts.base import expand_module_patterns
from buttress.domain.finding import Finding, compute_finding_fingerprint
from buttress.domain.graph import DependencyGraph

if TYPE_CHECKING:
    from buttress.contracts.declarative import DeclarativeContract


def evaluate_naming(
    contract: "DeclarativeContract",
    graph: DependencyGraph,
) -> list[Finding]:
    """Evaluate the naming_convention capability against the project graph."""
    findings: list[Finding] = []
    all_nodes = set(graph.nodes)
    targets = expand_module_patterns(contract.module_patterns, all_nodes, as_packages=True)

    for mod in sorted(targets):
        leaf = mod.split(".")[-1]
        if leaf == "__init__":
            continue
        subject = mod if contract.match_target == "full_path" else leaf
        violation_reasons: list[str] = []

        if contract.required_prefix and not subject.startswith(contract.required_prefix):
            violation_reasons.append(f"missing prefix '{contract.required_prefix}'")
        if contract.required_suffix and not subject.endswith(contract.required_suffix):
            violation_reasons.append(f"missing suffix '{contract.required_suffix}'")
        if contract.regex_pattern and not re.match(contract.regex_pattern, subject):
            violation_reasons.append(f"does not match pattern '{contract.regex_pattern}'")

        if violation_reasons:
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
                    id=f"naming_{mod}",
                    rule_name=contract.name,
                    contract_type=contract.contract_type,
                    severity=contract.severity,
                    message=f"Declarative contract violation: module '{mod}' naming violation: {', '.join(violation_reasons)}.",
                    import_chain=(mod,),
                    location=loc,
                    guidance=contract.guidance or f"Rename '{mod}' to conform to naming standard.",
                    rationale=contract.rationale,
                    team_owner=contract.team_owner,
                    fingerprint=fp,
                    details={
                        "capability": contract.capability,
                        "violation_type": "naming_violation",
                        "module": mod,
                        "leaf_name": leaf,
                        "match_target": contract.match_target,
                        "subject": subject,
                        "reasons": violation_reasons,
                    },
                )
            )
    return findings
