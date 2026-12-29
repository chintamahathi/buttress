"""Evaluator for the ``module_ownership`` declarative capability."""

from __future__ import annotations

import fnmatch
from typing import TYPE_CHECKING, Optional

from buttress.contracts.base import matches_any_ignore_rule
from buttress.domain.finding import Finding, compute_finding_fingerprint
from buttress.domain.graph import DependencyGraph

if TYPE_CHECKING:
    from buttress.contracts.declarative import DeclarativeContract


def evaluate_ownership(
    contract: "DeclarativeContract",
    graph: DependencyGraph,
) -> list[Finding]:
    """Evaluate the module_ownership capability against the project graph."""
    findings: list[Finding] = []
    all_nodes = set(graph.nodes)

    def get_owner(mod_name: str) -> Optional[str]:
        matches = [
            (pat, owner)
            for pat, owner in contract.ownership_map.items()
            if pat == mod_name or fnmatch.fnmatch(mod_name, pat) or mod_name.startswith(f"{pat}.")
        ]
        if not matches:
            return None
        return max(matches, key=lambda item: len(item[0]))[1]

    for src in sorted(all_nodes):
        src_owner = get_owner(src)
        if not src_owner:
            continue
        for tgt in sorted(graph.direct_dependencies(src)):
            tgt_owner = get_owner(tgt)
            if not tgt_owner or src_owner == tgt_owner:
                continue
            if matches_any_ignore_rule(src, tgt, contract.ignore_rules):
                continue

            is_allowed = False
            for pair in contract.allowed_cross_boundary:
                if isinstance(pair, str):
                    clean_pair = pair.strip()
                    if "->" in clean_pair:
                        p_from, p_to = [p.strip() for p in clean_pair.split("->", 1)]
                        if (p_from == src_owner or fnmatch.fnmatch(src_owner, p_from)) and (p_to == tgt_owner or fnmatch.fnmatch(tgt_owner, p_to)):
                            is_allowed = True
                            break
                elif isinstance(pair, dict):
                    p_from = str(pair.get("from", "")).strip()
                    p_to = str(pair.get("to", "")).strip()
                    if (p_from == src_owner or fnmatch.fnmatch(src_owner, p_from)) and (p_to == tgt_owner or fnmatch.fnmatch(tgt_owner, p_to)):
                        is_allowed = True
                        break

            if not is_allowed and contract.disallow_cross_boundary:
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
                        id=f"ownership_{src}_{tgt}",
                        rule_name=contract.name,
                        contract_type=contract.contract_type,
                        severity=contract.severity,
                        message=f"Declarative contract violation: unauthorized cross-boundary call from '{src}' (owner: {src_owner}) to '{tgt}' (owner: {tgt_owner}).",
                        import_chain=(src, tgt),
                        location=loc,
                        guidance=contract.guidance or f"Cross-boundary dependency between '{src_owner}' and '{tgt_owner}' requires explicit authorization.",
                        rationale=contract.rationale,
                        team_owner=contract.team_owner or src_owner,
                        fingerprint=fp,
                        details={
                            "capability": contract.capability,
                            "violation_type": "unauthorized_cross_boundary",
                            "source": src,
                            "target": tgt,
                            "source_owner": src_owner,
                            "target_owner": tgt_owner,
                        },
                    )
                )
    return findings
