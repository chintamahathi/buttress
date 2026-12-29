"""REST route registration for contracts, violations, and checking resources."""

from __future__ import annotations

import json
from typing import Any

from buttress.api.project import Project
from buttress.domain.exceptions import (
    ConfigurationError,
    PluginError,
    SecurityTraversalError,
    UnresolvedModuleError,
)
from buttress.remediation.transaction import (
    RemediationTransactionError,
    RollbackConflictError,
    StaleFileError,
)
from buttress.server.api.metadata import get_about_metadata, get_cli_reference, read_local_doc
from buttress.server.api.routes._helpers import json_bool, parse_remediation_scope
from buttress.server.api.routes.projects import _active_config_file
from buttress.server.router import (
    Request,
    Response,
    Router,
    error_response,
    json_response,
)


def register_contracts(router: Router, project: Project) -> None:
    """Register contract listing/creation/deletion/audit and violation/check endpoints."""

    @router.get("/api/v1/contracts/types")
    def get_contract_types(req: Request) -> Response:
        """List all registered contract types with introspected metadata."""
        try:
            registry = getattr(project._contract_service, "registry", None)
            if registry is None:
                from buttress.contracts.registry import ContractRegistry
                registry = ContractRegistry()

            metadata_list = registry.list_metadata()
            return json_response({
                "types": [m.to_dict() for m in metadata_list],
                "count": len(metadata_list),
            })
        except Exception as exc:
            return error_response(f"Failed to fetch contract types: {exc}", status_code=500)

    @router.get("/api/v1/contracts/audit")
    def get_contract_audit(req: Request) -> Response:
        """Audit project contracts for contradictions, conflicts, and ineffectiveness."""
        try:
            audit_result = project.audit_contracts()
            return json_response(audit_result)
        except Exception as exc:
            return error_response(f"Contract audit failed: {exc}", status_code=500)

    @router.get("/api/v1/contracts")
    def get_contracts(req: Request) -> Response:
        """Return all declared architectural contracts and module policies."""
        try:
            contracts = project.config.contracts or []
            data: list[dict[str, Any]] = []
            for c in contracts:
                entry = {
                    "name": c.get("name", "UnnamedContract"),
                    "type": c.get("type", "CustomContract"),
                    "description": c.get("description", ""),
                    "severity": c.get("severity", "error"),
                }
                for k, v in c.items():
                    if k not in entry:
                        entry[k] = v
                data.append(entry)
            cfg_file = _active_config_file(project)
            return json_response({
                "contracts": data,
                "count": len(data),
                "config_file": cfg_file.name,
                "config_path": str(cfg_file),
            })
        except Exception as exc:
            return error_response(f"Failed to fetch contracts: {exc}", status_code=500)

    @router.get("/api/v1/contracts/{contract_name}")
    def get_single_contract(req: Request) -> Response:
        """Fetch a specific architectural contract by name."""
        try:
            contract_name = req.path_params.get("contract_name", "")
            if contract_name == "types":
                return get_contract_types(req)
            if contract_name == "audit":
                return get_contract_audit(req)
            contracts = project.config.contracts or []
            matched = next((c for c in contracts if c.get("name") == contract_name), None)
            if not matched:
                return error_response(f"Contract '{contract_name}' not found", status_code=404, code="NOT_FOUND")
            return json_response(matched)
        except Exception as exc:
            return error_response(f"Failed to fetch contract: {exc}", status_code=500)

    @router.post("/api/v1/contracts")
    def post_contracts(req: Request) -> Response:
        """Create or update a contract definition."""
        try:
            try:
                body = req.json()
            except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                return error_response(f"Invalid JSON request body: {exc}", status_code=400)
            if not isinstance(body, dict):
                return error_response("Request body must be a JSON object", status_code=400)
            name = body.get("name")
            if not name or not isinstance(name, str) or not name.strip():
                return error_response("Contract 'name' must be a non-empty string", status_code=400)
            ctype = body.get("type", "forbidden")
            if not isinstance(ctype, str) or not ctype.strip():
                return error_response("Contract 'type' must be a non-empty string", status_code=400)
            severity = body.get("severity", "error")
            if severity not in ("error", "warning", "info", "hint"):
                return error_response(f"Invalid severity '{severity}'", status_code=400)

            new_contract = {
                "name": name.strip(),
                "type": ctype.strip(),
                "description": body.get("description", ""),
                "severity": severity,
            }
            for k, v in body.items():
                if k not in new_contract:
                    new_contract[k] = v

            project.add_or_update_contract(new_contract)
            return json_response({"status": "created", "contract": new_contract}, status_code=201)
        except (ConfigurationError, ValueError) as exc:
            return error_response(f"Invalid contract configuration: {exc}", status_code=400)
        except Exception as exc:
            return error_response(f"Failed to create contract: {exc}", status_code=500)

    @router.delete("/api/v1/contracts/{contract_name}")
    def delete_contract(req: Request) -> Response:
        """Delete an architectural contract by name."""
        try:
            contract_name = req.path_params.get("contract_name", "")
            deleted = project.delete_contract(contract_name)
            if not deleted:
                return error_response(f"Contract '{contract_name}' not found", status_code=404, code="NOT_FOUND")

            return json_response({"status": "deleted", "contract_name": contract_name})
        except Exception as exc:
            return error_response(f"Failed to delete contract: {exc}", status_code=500)

    @router.put("/api/v1/contracts/{contract_name}")
    def put_contract(req: Request) -> Response:
        """Update an architectural contract by name."""
        try:
            contract_name = req.path_params.get("contract_name", "")
            try:
                body = req.json()
            except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                return error_response(f"Invalid JSON request body: {exc}", status_code=400)
            if not isinstance(body, dict):
                return error_response("Request body must be a JSON object", status_code=400)

            name = body.get("name") or contract_name
            if not name or not isinstance(name, str) or not name.strip():
                return error_response("Contract 'name' must be a non-empty string", status_code=400)
            ctype = body.get("type", "forbidden")
            if not isinstance(ctype, str) or not ctype.strip():
                return error_response("Contract 'type' must be a non-empty string", status_code=400)
            severity = body.get("severity", "error")
            if severity not in ("error", "warning", "info", "hint"):
                return error_response(f"Invalid severity '{severity}'", status_code=400)

            updated_contract = {
                "name": name.strip(),
                "type": ctype.strip(),
                "description": body.get("description", ""),
                "severity": severity,
            }
            for k, v in body.items():
                if k not in updated_contract:
                    updated_contract[k] = v

            project.add_or_update_contract(updated_contract, replace_name=contract_name)
            return json_response({"status": "updated", "contract": updated_contract}, status_code=200)
        except (ConfigurationError, ValueError) as exc:
            return error_response(f"Invalid contract configuration: {exc}", status_code=400)
        except Exception as exc:
            return error_response(f"Failed to update contract: {exc}", status_code=500)

    @router.get("/api/v1/violations/{finding_id}")
    def get_violation(req: Request) -> Response:
        """Deep diagnostic view for a specific architectural violation finding."""
        try:
            finding_id = req.path_params.get("finding_id", "")
            active_violations, suppressed_violations, _ = project.check()
            all_findings = active_violations + suppressed_violations

            matched = next(
                (f for f in all_findings if getattr(f, "id", None) == finding_id or getattr(f, "finding_id", None) == finding_id),
                None,
            )
            if not matched:
                return error_response(f"Violation '{finding_id}' not found", status_code=404, code="NOT_FOUND")

            chain = list(getattr(matched, "import_chain", ())) or list(getattr(matched, "dependency_chain", ()))
            importer = chain[0] if chain else getattr(matched, "importer", "")
            imported = chain[-1] if len(chain) > 1 else getattr(matched, "imported", "")

            return json_response({
                "id": getattr(matched, "id", getattr(matched, "finding_id", "")),
                "rule_name": matched.rule_name,
                "severity": matched.severity.value if hasattr(matched.severity, "value") else str(matched.severity),
                "importer": importer,
                "imported": imported,
                "message": matched.message,
                "location": {
                    "file": str(matched.location.file_path) if matched.location and matched.location.file_path else "",
                    "line": matched.location.line if matched.location else None,
                    "column": matched.location.column if matched.location else None,
                } if matched.location else None,
                "dependency_chain": chain,
                "remediation_hint": getattr(matched, "guidance", getattr(matched, "remediation_hint", "")),
                "is_suppressed": matched in suppressed_violations,
            })
        except UnresolvedModuleError as exc:
            return error_response(f"Analysis incomplete: {exc}", status_code=422, code="ANALYSIS_INCOMPLETE")
        except Exception as exc:
            return error_response(f"Failed to fetch violation details: {exc}", status_code=500)

    @router.post("/api/v1/check")
    def post_check(req: Request) -> Response:
        """Execute full architecture evaluation against contracts and policies."""
        try:
            apply_baseline = False
            if req.body_bytes:
                try:
                    body = req.json()
                except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                    return error_response(f"Invalid JSON request body: {exc}", status_code=400)
                if not isinstance(body, dict):
                    return error_response("Request body must be a JSON object", status_code=400)
                try:
                    apply_baseline = json_bool(body, "apply_baseline")
                except ValueError as exc:
                    return error_response(str(exc), status_code=400, code="BAD_REQUEST")

            active_violations, suppressed_violations, summary = project.check()
            baselined_count = 0
            if apply_baseline and project.baseline is not None:
                cmp = project.compare_baseline(active_violations)
                baselined_count = len(cmp.retained_findings)
                active_violations = cmp.new_findings

            def serialize_finding(f: Any) -> dict[str, Any]:
                chain = list(getattr(f, "import_chain", ())) or list(getattr(f, "dependency_chain", ()))
                importer = chain[0] if chain else getattr(f, "importer", "")
                imported = chain[-1] if len(chain) > 1 else getattr(f, "imported", "")
                return {
                    "id": getattr(f, "id", getattr(f, "finding_id", "")),
                    "rule_name": f.rule_name,
                    "severity": f.severity.value if hasattr(f.severity, "value") else str(f.severity),
                    "importer": importer,
                    "imported": imported,
                    "message": f.message,
                    "location": {
                        "file": str(f.location.file_path) if f.location and f.location.file_path else "",
                        "line": f.location.line if f.location else None,
                        "column": f.location.column if f.location else None,
                    } if f.location else None,
                    "dependency_chain": chain,
                    "remediation_hint": getattr(f, "guidance", getattr(f, "remediation_hint", "")),
                }

            failing_severities = (
                {"error", "warning"} if project.config.treat_warnings_as_errors else {"error"}
            )
            active_failing = [
                f for f in active_violations
                if (f.severity.value if hasattr(f.severity, "value") else str(f.severity)) in failing_severities
            ]
            return json_response({
                "passed": len(active_failing) == 0,
                "active_violations": [serialize_finding(f) for f in active_violations],
                "suppressed_violations": [serialize_finding(f) for f in suppressed_violations],
                "active_count": len(active_violations),
                "suppressed_count": len(suppressed_violations),
                "baseline_applied": apply_baseline,
                "baselined_count": baselined_count,
            })
        except UnresolvedModuleError as exc:
            return error_response(f"Analysis incomplete: {exc}", status_code=422, code="ANALYSIS_INCOMPLETE")
        except Exception as exc:
            return error_response(f"Check failed: {exc}", status_code=500)


def _active_config_file(project: Project) -> Any:
    cfg_path = getattr(project, "config_path", None)
    return str(cfg_path) if cfg_path else None
