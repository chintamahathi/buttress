"""Evaluator for the ``forbidden_dependencies`` declarative capability."""

from __future__ import annotations

import fnmatch
from typing import TYPE_CHECKING

from buttress.contracts.base import (
    expand_module_patterns,
    filter_ignored_edges,
    matches_any_ignore_rule,
)
from buttress.domain.finding import Finding, compute_finding_fingerprint
from buttress.domain.graph import DependencyGraph

if TYPE_CHECKING:
    from buttress.contracts.declarative import DeclarativeContract


def is_exception(contract: "DeclarativeContract", src: str, tgt: str) -> bool:
    """Return True if the ``src -> tgt`` pair is exempted via ``exceptions``."""
    normalized_pairs = {
        f"{src} -> {tgt}",
        f"{src}->{tgt}",
        f"{src} -> {tgt}".replace(" ", ""),
    }
    for exc in contract.exceptions:
        clean_exc = exc.strip()
        if clean_exc in normalized_pairs or clean_exc == src:
            return True
        if "->" in clean_exc:
            e_src, e_tgt = [p.strip() for p in clean_exc.split("->", 1)]
            if (e_src == src or fnmatch.fnmatch(src, e_src)) and (
                e_tgt == tgt or fnmatch.fnmatch(tgt, e_tgt)
            ):
                return True
    return False


def evaluate_forbidden(
    contract: "DeclarativeContract",
    graph: DependencyGraph,
) -> list[Finding]:
    """Evaluate the forbidden_dependencies capability against the project graph."""
    findings: list[Finding] = []
    all_nodes = set(graph.nodes)
    sources = expand_module_patterns(contract.source_modules, all_nodes, as_packages=contract.as_packages)
    targets = expand_module_patterns(contract.forbidden_modules, all_nodes, as_packages=contract.as_packages)
    search_graph = graph if contract.allow_indirect else filter_ignored_edges(graph, contract.ignore_rules)

    for src in sorted(sources):
        if contract.allow_indirect:
            # Direct dependencies only
            for tgt in sorted(targets):
                if src == tgt:
                    continue
                if graph.has_edge(src, tgt):
                    if matches_any_ignore_rule(src, tgt, contract.ignore_rules):
                        continue
                    if is_exception(contract, src, tgt):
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
                            id=f"forbidden_{src}_{tgt}",
                            rule_name=contract.name,
                            contract_type=contract.contract_type,
                            severity=contract.severity,
                            message=f"Declarative contract violation: prohibited direct import from '{src}' to '{tgt}'.",
                            import_chain=(src, tgt),
                            location=loc,
                            guidance=contract.guidance or f"Remove or invert import from '{src}' to '{tgt}'.",
                            rationale=contract.rationale,
                            team_owner=contract.team_owner,
                            fingerprint=fp,
                            details={
                                "capability": contract.capability,
                                "violation_type": "forbidden_dependency",
                                "source": src,
                                "target": tgt,
                            },
                        )
                    )
        else:
            # Direct and indirect dependencies prohibited
            targets_set = set(targets) - {src}
            chains_map = search_graph.find_shortest_chains_to_targets(src, targets_set)
            for tgt in sorted(chains_map.keys()):
                chain = chains_map[tgt]
                if is_exception(contract, src, tgt):
                    continue

                first_edge = search_graph.get_edge(chain[0], chain[1])
                loc = first_edge.sites[0].location if first_edge and first_edge.sites else None
                fp = compute_finding_fingerprint(
                    rule_name=contract.name,
                    contract_type=contract.contract_type,
                    source_module=src,
                    target_module=tgt,
                    relative_file_path=loc.file_path.as_posix() if loc else None,
                )
                findings.append(
                    Finding(
                        id=f"forbidden_{src}_{tgt}",
                        rule_name=contract.name,
                        contract_type=contract.contract_type,
                        severity=contract.severity,
                        message=f"Declarative contract violation: prohibited dependency chain '{' -> '.join(chain)}'.",
                        import_chain=tuple(chain),
                        location=loc,
                        guidance=contract.guidance or f"Break the dependency chain from '{src}' to '{tgt}'.",
                        rationale=contract.rationale,
                        team_owner=contract.team_owner,
                        fingerprint=fp,
                        details={
                            "capability": contract.capability,
                            "violation_type": "forbidden_dependency",
                            "source": src,
                            "target": tgt,
                            "chain": chain,
                        },
                    )
                )
    return findings
