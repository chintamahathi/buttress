"""REST route registration for project/scan/graph/analysis resources."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from buttress.api.project import Project
from buttress.server.router import (
    Request,
    Response,
    Router,
    error_response,
    json_response,
    text_response,
)


def _active_config_file(project: Project) -> Path:
    cfg_path = getattr(project, "config_path", None)
    return Path(cfg_path) if cfg_path else (project.project_root / "buttress.toml")


def register_projects(router: Router, project: Project) -> None:
    """Register project, scan, graph, module, cycles, health, and dependency-path endpoints."""

    @router.get("/api/v1/project")
    def get_project(req: Request) -> Response:
        """Return project metadata, discovered packages, and high-level counts."""
        try:
            # Ensure scan has run
            if project.graph is None:
                project.scan()

            graph = project.graph
            modules = list(graph.nodes) if graph else []
            edges_count = graph.edge_count if graph else 0

            # Compute package clusters
            packages = sorted(list({m.split(".")[0] for m in modules}))

            # Find cycles using Tarjan SCC
            cycles = graph.find_cycles() if graph else []

            # Check contracts count
            contracts = project.config.contracts or []
            cfg_file = _active_config_file(project)

            return json_response({
                "project_name": project.name,
                "project_root": str(project.project_root),
                "config_file": cfg_file.name,
                "config_path": str(cfg_file),
                "source_roots": [str(sr) for sr in project.source_roots],
                "packages": packages,
                "total_modules": len(modules),
                "total_edges": edges_count,
                "total_contracts": len(contracts),
                "cycles_count": len(cycles),
                "cache_enabled": bool(getattr(project.config, "cache_dir", None)),
            })
        except Exception as exc:
            return error_response(f"Failed to fetch project info: {exc}", status_code=500)

    @router.post("/api/v1/scan")
    def post_scan(req: Request) -> Response:
        """Trigger project scan and rebuild dependency graph."""
        try:
            force = (req.query_param("force", "false") or "false").lower() == "true"
            scan_res = project.scan(force=force)
            graph = project.graph
            modules = list(graph.nodes) if graph else []
            scanned_count = scan_res.scanned_files_count or (len(scan_res.project.modules) if scan_res.project else 0)
            return json_response({
                "status": "success",
                "scanned_files": scanned_count,
                "total_modules": len(modules),
                "total_edges": graph.edge_count if graph else 0,
            })
        except Exception as exc:
            return error_response(f"Scan failed: {exc}", status_code=500)

    @router.get("/api/v1/graph")
    def get_graph(req: Request) -> Response:
        """Return dependency graph nodes and edges with optional package or module filtering."""
        try:
            if project.graph is None:
                project.scan()
            graph = project.graph
            assert graph is not None

            pkg_filter = req.query_param("package")
            selected_module = req.query_param("module")

            # Gather modules
            modules = list(graph.nodes)
            if pkg_filter and pkg_filter != "all":
                modules = [m for m in modules if m == pkg_filter or m.startswith(f"{pkg_filter}.")]

            # If neighborhood around selected module is requested
            if selected_module and graph.has_node(selected_module):
                sub_modules = {selected_module}
                for imp in graph.direct_dependencies(selected_module):
                    sub_modules.add(imp)
                for dep in graph.direct_dependents(selected_module):
                    sub_modules.add(dep)
                modules = [m for m in modules if m in sub_modules]

            # Construct nodes
            nodes: list[dict[str, Any]] = []
            for mod in modules:
                direct_imports = graph.direct_dependencies(mod)
                direct_dependents = graph.direct_dependents(mod)
                ca = len(direct_dependents)
                ce = len(direct_imports)
                instability = (ce / (ca + ce)) if (ca + ce) > 0 else 0.0

                nodes.append({
                    "id": mod,
                    "label": mod.split(".")[-1],
                    "package": mod.split(".")[0],
                    "afferent_ca": ca,
                    "efferent_ce": ce,
                    "instability": round(instability, 2),
                })

            # Construct edges
            nodes_set = set(modules)
            edges: list[dict[str, Any]] = []
            for src, tgts in graph._forward.items():
                if src not in nodes_set:
                    continue
                for tgt, edge in tgts.items():
                    if tgt not in nodes_set:
                        continue
                    edges.append({
                        "id": f"{src}->{tgt}",
                        "source": src,
                        "target": tgt,
                        "weight": edge.count,
                        "is_type_checking": edge.is_type_checking_only,
                        "symbols": [site.symbol for site in edge.sites if site.symbol],
                    })

            # Find cycles to annotate nodes
            cycles = graph.find_cycles()
            cycle_nodes = {m for c in cycles for m in c}
            for n in nodes:
                n["in_cycle"] = n["id"] in cycle_nodes

            return json_response({
                "nodes": nodes,
                "edges": edges,
                "cycles": cycles,
            })
        except Exception as exc:
            return error_response(f"Failed to build graph: {exc}", status_code=500)

    @router.get("/api/v1/modules/{module_id}")
    def get_module(req: Request) -> Response:
        """Return deep inspector details for a specific module."""
        try:
            if project.graph is None:
                project.scan()
            graph = project.graph
            assert graph is not None

            module_id = req.path_params.get("module_id", "")
            if not graph.has_node(module_id):
                return error_response(f"Module '{module_id}' not found in project.", status_code=404)

            direct_imports = graph.direct_dependencies(module_id)
            direct_dependents = graph.direct_dependents(module_id)
            ca = len(direct_dependents)
            ce = len(direct_imports)

            # Find source file if available
            source_file_path = None
            if project._scan_result and project._scan_result.project:
                mod = project._scan_result.project.get_module(module_id)
                if mod and mod.primary_file:
                    source_file_path = str(mod.primary_file.path)

            cycles = graph.find_cycles()
            in_cycle = any(module_id in c for c in cycles)

            return json_response({
                "module_id": module_id,
                "package": module_id.split(".")[0],
                "file_path": source_file_path,
                "in_cycle": in_cycle,
                "afferent_ca": ca,
                "efferent_ce": ce,
                "instability": round(ce / (ca + ce), 2) if (ca + ce) > 0 else 0.0,
                "direct_imports": sorted(list(direct_imports)),
                "direct_dependents": sorted(list(direct_dependents)),
            })
        except Exception as exc:
            return error_response(f"Failed to fetch module details: {exc}", status_code=500)

    @router.get("/api/v1/cycles")
    def get_cycles(req: Request) -> Response:
        """Return circular dependencies computed by Tarjan's SCC algorithm."""
        try:
            if project.graph is None:
                project.scan()
            assert project.graph is not None
            cycles = project.graph.find_cycles()
            return json_response({"cycles": cycles, "count": len(cycles)})
        except Exception as exc:
            return error_response(f"Failed to compute cycles: {exc}", status_code=500)

    @router.get("/api/v1/health")
    def get_health(req: Request) -> Response:
        """Return documented architectural health metrics and stability indexes."""
        try:
            if project.graph is None:
                project.scan()
            assert project.graph is not None

            graph = project.graph
            modules = list(graph.nodes)
            total_m = graph.node_count
            cycles = graph.find_cycles()
            cyclic_nodes = {m for c in cycles for m in c}

            # Calculate package instability index
            pkg_instabilities: dict[str, float] = {}
            packages = list({m.split(".")[0] for m in modules})
            for pkg in packages:
                pkg_mods = [m for m in modules if m == pkg or m.startswith(f"{pkg}.")]
                ca = sum(len(graph.direct_dependents(m)) for m in pkg_mods)
                ce = sum(len(graph.direct_dependencies(m)) for m in pkg_mods)
                i = (ce / (ca + ce)) if (ca + ce) > 0 else 0.0
                pkg_instabilities[pkg] = round(i, 3)

            # Cycle density: ratio of nodes in cycles to total nodes
            cycle_density = round(len(cyclic_nodes) / total_m, 3) if total_m > 0 else 0.0

            return json_response({
                "total_modules": total_m,
                "total_edges": graph.edge_count,
                "circular_cycles": len(cycles),
                "cyclic_nodes_count": len(cyclic_nodes),
                "cycle_density": cycle_density,
                "package_instability": pkg_instabilities,
                "formulas": {
                    "instability": "I = Ce / (Ca + Ce), where Ce is efferent coupling (outgoing) and Ca is afferent (incoming)",
                    "cycle_density": "ratio of cyclic modules to total modules in the graph",
                },
            })
        except Exception as exc:
            return error_response(f"Failed to compute health: {exc}", status_code=500)

    @router.get("/api/v1/dependencies/path")
    def get_dependency_path(req: Request) -> Response:
        """Compute shortest directed import path between two modules."""
        try:
            source = (req.query_param("source") or "").strip()
            target = (req.query_param("target") or "").strip()
            if not source or not target:
                return error_response("Query parameters 'source' and 'target' are required.", status_code=400)

            if project.graph is None:
                project.scan()
            graph = project.graph
            assert graph is not None

            chain = graph.find_shortest_chain(source, target)
            if not chain:
                return json_response({
                    "source": source,
                    "target": target,
                    "connected": False,
                    "length": 0,
                    "chain": [],
                    "edges": [],
                })

            edges_info: list[dict[str, Any]] = []
            for i in range(len(chain) - 1):
                s = chain[i]
                t = chain[i + 1]
                edge = graph.get_edge(s, t)
                first_site = edge.sites[0] if edge and edge.sites else None
                edges_info.append({
                    "source": s,
                    "target": t,
                    "count": edge.count if edge else 1,
                    "file": first_site.location.file_path.as_posix() if first_site and first_site.location else "",
                    "line": first_site.location.line if first_site and first_site.location else None,
                })

            return json_response({
                "source": source,
                "target": target,
                "connected": True,
                "length": max(0, len(chain) - 1),
                "chain": chain,
                "edges": edges_info,
            })
        except Exception as exc:
            return error_response(f"Failed to compute dependency path: {exc}", status_code=500)
