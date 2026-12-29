"""AST-driven semantic import transformation and safety verification engine.

Semantically sound, AST-driven import transformation and safety verification.
Resolves local bindings, rewrites downstream references, classifies safety, and
verifies replacement targets. Low-level source-coordinate primitives live in
:mod:`buttress.remediation.source_transformer`.
"""

from __future__ import annotations

import ast
import importlib.util
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional, Sequence

from buttress.remediation.models import FileEdit, FixabilityStatus, SafetyClassification
from buttress.remediation.source_transformer import (
    SourceCodeTransformer,
    SourceTransformationError,
)


@dataclass(frozen=True)
class ImportTransformationResult:
    """Outcome of a semantic import transformation with safety and binding analysis."""

    modified_source: str
    edits: list[FileEdit]
    safety: SafetyClassification
    fixability: FixabilityStatus
    bound_name_changed: bool
    references_rewritten: int
    explanation: str
    blocked_reason: Optional[str] = None
    warnings: list[str] = field(default_factory=list)


class SemanticImportTransformer:
    """Semantically-sound, AST-driven import transformation and safety verification engine."""

    @staticmethod
    def _ast_span_to_char_coords(
        lines: Sequence[str],
        node: ast.AST,
        fallback_len: int,
    ) -> tuple[int, int, int, int]:
        """Convert an AST node's UTF-8 byte column span into 1-indexed lines and 0-indexed char columns."""
        start_line = getattr(node, "lineno", 1)
        end_line = getattr(node, "end_lineno", start_line)
        if start_line < 1 or start_line > len(lines) or end_line < 1 or end_line > len(lines):
            raise SourceTransformationError(
                f"AST node line span {start_line}-{end_line} is out of bounds for source with {len(lines)} lines.",
                line=start_line,
            )
        start_col_byte = getattr(node, "col_offset", 0)
        start_col = SourceCodeTransformer._byte_col_to_char_col(lines[start_line - 1], start_col_byte)
        end_col_byte = getattr(node, "end_col_offset", None)
        end_col = (
            SourceCodeTransformer._byte_col_to_char_col(lines[end_line - 1], end_col_byte)
            if isinstance(end_col_byte, int)
            else start_col + fallback_len
        )
        return (start_line, start_col, end_line, end_col)

    @staticmethod
    def find_attribute_chains(
        tree: ast.AST,
        target_module: str,
        ignore_lines: Optional[set[int]] = None,
        *,
        source: Optional[str] = None,
        source_lines: Optional[Sequence[str]] = None,
    ) -> list[tuple[int, int, int, int]]:
        """Locate all AST references to target_module (e.g. 'app.legacy.crypto').

        Requires ``source`` or ``source_lines`` to convert AST UTF-8 byte offsets
        into Python string character column indices.
        Returns list of (start_line, start_col, end_line, end_col).
        """
        if source_lines is not None:
            lines: Sequence[str] = source_lines
        elif source is not None:
            lines = source.replace("\r\n", "\n").split("\n")
        else:
            raise ValueError(
                "SemanticImportTransformer.find_attribute_chains() requires 'source' or "
                "'source_lines' to convert AST UTF-8 byte offsets to character columns."
            )

        parts = target_module.split(".")
        matches: list[tuple[int, int, int, int]] = []
        ignored = ignore_lines or set()

        for node in ast.walk(tree):
            if getattr(node, "lineno", None) in ignored:
                continue

            # Case A: Multi-part attribute chain (e.g. app.legacy.crypto)
            if len(parts) > 1 and isinstance(node, ast.Attribute):
                curr: ast.AST = node
                node_parts = []
                while isinstance(curr, ast.Attribute):
                    node_parts.append(curr.attr)
                    curr = curr.value
                if isinstance(curr, ast.Name):
                    node_parts.append(curr.id)
                    chain = list(reversed(node_parts))
                    if chain == parts:
                        matches.append(
                            SemanticImportTransformer._ast_span_to_char_coords(
                                lines, node, len(target_module)
                            )
                        )

            # Case B: Single identifier (e.g. crypto)
            elif len(parts) == 1 and isinstance(node, ast.Name) and node.id == target_module:
                if not isinstance(getattr(node, "ctx", None), ast.Store):
                    matches.append(
                        SemanticImportTransformer._ast_span_to_char_coords(
                            lines, node, len(target_module)
                        )
                    )

        return matches

    @staticmethod
    def detect_dynamic_constructs(tree: ast.AST) -> tuple[bool, bool, list[str]]:
        """Detect wildcard imports, getattr, globals(), locals(), or dynamic reflection."""
        has_wildcard = False
        has_dynamic = False
        warnings: list[str] = []

        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                if any(alias.name == "*" for alias in node.names):
                    has_wildcard = True
                    warnings.append("Module contains wildcard imports ('*'), making symbol resolution ambiguous.")
            elif isinstance(node, ast.Call):
                func_name = ""
                if isinstance(node.func, ast.Name):
                    func_name = node.func.id
                elif isinstance(node.func, ast.Attribute):
                    func_name = node.func.attr
                if func_name in ("getattr", "setattr", "eval", "exec", "globals", "locals", "__import__", "import_module"):
                    has_dynamic = True
                    warnings.append(f"Module contains dynamic reflection construct: '{func_name}'.")

        return has_wildcard, has_dynamic, warnings

    @staticmethod
    def verify_replacement(
        project_root: Optional[Path],
        new_module: str,
        symbol: Optional[str] = None,
        relative_to: Optional[Path] = None,
        strict_exists: bool = False,
    ) -> tuple[bool, Optional[str]]:
        """Statically verify whether the replacement module and symbol exist."""
        if not project_root:
            return True, None

        norm_root = Path(project_root).resolve()

        # 1. Relative import resolution
        found_path: Optional[Path] = None
        if new_module.startswith("."):
            if not relative_to:
                return True, None
            dots = len(new_module) - len(new_module.lstrip("."))
            sub_mod = new_module.lstrip(".")
            base_dir = Path(relative_to)
            for _ in range(dots - 1):
                base_dir = base_dir.parent
            file_cand = base_dir / (sub_mod.replace(".", "/") + ".py")
            init_cand = base_dir / sub_mod.replace(".", "/") / "__init__.py"
            found_path = file_cand if file_cand.is_file() else (init_cand if init_cand.is_file() else None)
        else:
            # 2. Absolute import resolution in project
            mod_path = new_module.replace(".", "/")
            candidates = [
                norm_root / (mod_path + ".py"),
                norm_root / mod_path / "__init__.py",
                norm_root / "src" / (mod_path + ".py"),
                norm_root / "src" / mod_path / "__init__.py",
            ]
            found_path = next((c for c in candidates if c.is_file()), None)

        if found_path:
            # Module exists on disk. If symbol requested, inspect its AST
            if symbol:
                try:
                    target_tree = ast.parse(found_path.read_text(encoding="utf-8"))
                    defined_symbols: set[str] = set()
                    for b_node in target_tree.body:
                        if isinstance(b_node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                            defined_symbols.add(b_node.name)
                        elif isinstance(b_node, (ast.Assign, ast.AnnAssign)):
                            # An annotation without a value does not create the name.
                            if b_node.value is None:
                                continue
                            targets = b_node.targets if isinstance(b_node, ast.Assign) else [b_node.target]
                            for t in targets:
                                if isinstance(t, ast.Name):
                                    defined_symbols.add(t.id)
                                    if t.id == "__all__" and isinstance(b_node.value, (ast.List, ast.Tuple)):
                                        for elt in b_node.value.elts:
                                            if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                                                defined_symbols.add(elt.value)
                        elif isinstance(b_node, (ast.Import, ast.ImportFrom)):
                            for a in b_node.names:
                                defined_symbols.add(a.asname or a.name)

                    if symbol not in defined_symbols:
                        return False, f"Symbol '{symbol}' not found in replacement module '{new_module}' at {found_path.as_posix()}."
                except Exception:
                    pass
            return True, None

        # 3. Standard library or environment installed package check
        try:
            first_pkg = new_module.lstrip(".").split(".")[0]
            if first_pkg:
                spec = importlib.util.find_spec(first_pkg)
                if spec is not None:
                    return True, None
        except Exception:
            pass

        if strict_exists:
            return False, f"Replacement module '{new_module}' does not exist on disk or in the Python runtime."
        return True, None

    @classmethod
    def transform(
        cls,
        file_path: Path | str,
        source: str,
        target_line: Optional[int],
        old_module: str,
        new_module: str,
        symbol: Optional[str] = None,
        new_symbol: Optional[str] = None,
        project_root: Optional[Path] = None,
        rewrite_references: bool = True,
        strict_match: bool = True,
        strict_verify: bool = False,
        comment: Optional[str] = None,
    ) -> ImportTransformationResult:
        """Execute semantically-sound AST import replacement and reference rewriting."""
        if target_line is None or target_line < 1:
            return ImportTransformationResult(
                modified_source=source,
                edits=[],
                safety=SafetyClassification.REQUIRES_ATTENTION,
                fixability=FixabilityStatus.BLOCKED,
                bound_name_changed=False,
                references_rewritten=0,
                explanation="Finding location line is missing or invalid.",
                blocked_reason="Missing line number.",
            )

        try:
            tree = ast.parse(source)
        except SyntaxError as exc:
            return ImportTransformationResult(
                modified_source=source,
                edits=[],
                safety=SafetyClassification.REQUIRES_ATTENTION,
                fixability=FixabilityStatus.BLOCKED,
                bound_name_changed=False,
                references_rewritten=0,
                explanation=f"Source file contains syntax errors: {exc.msg}",
                blocked_reason=f"SyntaxError at line {exc.lineno}",
            )

        node = SourceCodeTransformer.find_import_node_at_line(tree, target_line)
        if not node:
            return ImportTransformationResult(
                modified_source=source,
                edits=[],
                safety=SafetyClassification.REQUIRES_ATTENTION,
                fixability=FixabilityStatus.BLOCKED,
                bound_name_changed=False,
                references_rewritten=0,
                explanation=f"No import statement found at line {target_line}.",
                blocked_reason=f"Line {target_line} is not an import statement.",
            )

        lines = source.replace("\r\n", "\n").split("\n")
        start_line = node.lineno
        end_line = getattr(node, "end_lineno", node.lineno)

        if start_line > len(lines) or end_line > len(lines):
            return ImportTransformationResult(
                modified_source=source,
                edits=[],
                safety=SafetyClassification.REQUIRES_ATTENTION,
                fixability=FixabilityStatus.BLOCKED,
                bound_name_changed=False,
                references_rewritten=0,
                explanation="Target line index outside file range.",
                blocked_reason="Line number out of bounds.",
            )

        # Only a module or a dotted descendant can match, never an interior segment.
        matching_alias: Optional[ast.alias] = None
        parent_import = False
        if isinstance(node, ast.Import):
            matching_alias = next((
                a for a in node.names
                if a.name == old_module or a.name.startswith(old_module + ".")
            ), None)
            is_matching = matching_alias is not None
            matched_module = matching_alias.name if matching_alias else ""
        else:
            node_mod = "." * node.level + (node.module or "")
            matched_module = node_mod
            if node_mod == old_module or node_mod.startswith(old_module + "."):
                if symbol:
                    matching_alias = next((
                        a for a in node.names if symbol in (a.name, a.asname)
                    ), None)
                elif len(node.names) == 1:
                    matching_alias = node.names[0]
                is_matching = not symbol or matching_alias is not None
            else:
                # In "from app import legacy", the full module is app.legacy.
                prefix = node_mod + ("." if node.module else "")
                matching_alias = next((
                    a for a in node.names if prefix + a.name == old_module
                ), None)
                is_matching = matching_alias is not None and (
                    not symbol or symbol in (matching_alias.name, matching_alias.asname)
                )
                matched_module = old_module
                parent_import = not new_symbol

        if not is_matching:
            if strict_match:
                return ImportTransformationResult(
                    modified_source=source,
                    edits=[],
                    safety=SafetyClassification.REQUIRES_ATTENTION,
                    fixability=FixabilityStatus.BLOCKED,
                    bound_name_changed=False,
                    references_rewritten=0,
                    explanation=f"Import statement at line {target_line} does not match target module '{old_module}'.",
                    blocked_reason=f"Mismatched import at line {target_line}.",
                )
            else:
                return ImportTransformationResult(
                    modified_source=source,
                    edits=[],
                    safety=SafetyClassification.SAFE,
                    fixability=FixabilityStatus.MANUAL,
                    bound_name_changed=False,
                    references_rewritten=0,
                    explanation="No matching target module on specified line.",
                )

        has_wildcard, has_dynamic, dyn_warnings = cls.detect_dynamic_constructs(tree)

        eff_new_module = new_module + matched_module[len(old_module):]

        # Static target verification
        valid_target, verify_err = cls.verify_replacement(
            project_root=project_root,
            new_module=eff_new_module,
            symbol=None if parent_import else new_symbol or symbol,
            relative_to=Path(file_path).parent if project_root and file_path else None,
            strict_exists=strict_verify,
        )
        if not valid_target:
            return ImportTransformationResult(
                modified_source=source,
                edits=[],
                safety=SafetyClassification.REQUIRES_ATTENTION,
                fixability=FixabilityStatus.BLOCKED,
                bound_name_changed=False,
                references_rewritten=0,
                explanation=f"Cannot safely remediate: {verify_err}",
                blocked_reason=verify_err,
            )

        start_line, start_col, end_line, end_col = cls._ast_span_to_char_coords(
            lines, node, len(lines[end_line - 1])
        )
        first_line = lines[start_line - 1]
        last_line = lines[end_line - 1]
        prefix = first_line[:start_col]
        suffix = last_line[end_col:]
        indent_match = re.match(r"[ \t]*", first_line)
        indent = indent_match.group(0) if indent_match else ""
        shared_line = bool(prefix.strip()) or bool(re.match(r"\s*;", suffix))

        bound_name_changed = False
        references_rewritten = 0
        ref_edits: list[FileEdit] = []

        path_changed = False
        remaining = [a for a in node.names if a != matching_alias] if matching_alias else []
        retained = ""
        if remaining:
            parts = ", ".join(f"{a.name} as {a.asname}" if a.asname else a.name for a in remaining)
            original_prefix = f"from {node_mod} " if isinstance(node, ast.ImportFrom) else ""
            retained = f"{original_prefix}import {parts}"

        if isinstance(node, ast.ImportFrom):
            if parent_import and matching_alias:
                local_name = matching_alias.asname or matching_alias.name
                if eff_new_module.startswith("."):
                    parent, _, leaf = eff_new_module.rpartition(".")
                    if not parent.strip("."):
                        parent += "."
                    redirected = f"from {parent} import {leaf} as {local_name}"
                else:
                    redirected = f"import {eff_new_module} as {local_name}"
            else:
                selected = [matching_alias] if matching_alias else node.names
                sym_parts = []
                for a in selected:
                    name = new_symbol if new_symbol and a == matching_alias else a.name
                    if not a.asname and name != a.name:
                        bound_name_changed = True
                    sym_parts.append(f"{name} as {a.asname}" if a.asname else name)
                redirected = f"from {eff_new_module} import {', '.join(sym_parts)}"
        else:
            assert matching_alias is not None
            alias = matching_alias
            # An unaliased dotted import binds the root, even when the leaf is redirected.
            prior_binding = alias.asname or alias.name.split(".")[0]
            if symbol:
                replacement_ref = alias.asname or alias.name.split(".")[-1]
                redirected = f"from {eff_new_module} import {new_symbol or symbol} as {replacement_ref}"
            else:
                replacement_ref = alias.asname or eff_new_module
                redirected = f"import {eff_new_module}"
                if alias.asname:
                    redirected += f" as {alias.asname}"
            bound_name_changed = prior_binding != replacement_ref.split(".")[0]
            path_changed = not alias.asname and alias.name != replacement_ref
            if path_changed and rewrite_references:
                ref_spans = cls.find_attribute_chains(
                    tree,
                    alias.name,
                    ignore_lines=set(range(start_line, end_line + 1)),
                    source_lines=lines,
                )
                for r_line_s, r_col_s, r_line_e, r_col_e in ref_spans:
                    orig_ref = (
                        lines[r_line_s - 1][r_col_s:r_col_e]
                        if r_line_s == r_line_e
                        else "\n".join(
                            [
                                lines[r_line_s - 1][r_col_s:],
                                *lines[r_line_s : r_line_e - 1],
                                lines[r_line_e - 1][:r_col_e],
                            ]
                        )
                    )
                    ref_edits.append(
                        FileEdit(
                            file_path=Path(file_path),
                            start_line=r_line_s,
                            start_col=r_col_s,
                            end_line=r_line_e,
                            end_col=r_col_e,
                            replacement=replacement_ref,
                            original_text=orig_ref,
                        )
                    )
                references_rewritten = len(ref_edits)

        # Safety classification
        if has_wildcard or has_dynamic:
            safety = SafetyClassification.REQUIRES_ATTENTION
        elif bound_name_changed or path_changed:
            safety = SafetyClassification.POTENTIAL_BEHAVIORAL_CHANGE
        else:
            safety = SafetyClassification.SAFE

        if comment and shared_line:
            return ImportTransformationResult(
                modified_source=source,
                edits=[],
                safety=SafetyClassification.REQUIRES_ATTENTION,
                fixability=FixabilityStatus.BLOCKED,
                bound_name_changed=False,
                references_rewritten=0,
                explanation="Cannot safely insert a comment before an import sharing a line with other statements.",
                blocked_reason="Multi-statement line with comment insertion requires manual remediation.",
            )

        generated = [stmt for stmt in (retained, redirected) if stmt]
        if shared_line:
            replacement = "; ".join(generated)
        else:
            replacement = ("\n" + indent).join(generated)
        if comment:
            replacement = f"{comment}\n{indent}{replacement}"

        orig_stmt = (
            first_line[start_col:end_col]
            if start_line == end_line
            else "\n".join(
                [first_line[start_col:], *lines[start_line:end_line - 1], last_line[:end_col]]
            )
        )
        import_edit = FileEdit(
            file_path=Path(file_path),
            start_line=start_line,
            start_col=start_col,
            end_line=end_line,
            end_col=end_col,
            replacement=replacement,
            original_text=orig_stmt,
        )

        all_edits = [import_edit] + ref_edits

        try:
            modified_source = SourceCodeTransformer.apply_edits(source, all_edits)
        except Exception as exc:
            return ImportTransformationResult(
                modified_source=source,
                edits=[],
                safety=SafetyClassification.REQUIRES_ATTENTION,
                fixability=FixabilityStatus.BLOCKED,
                bound_name_changed=bound_name_changed,
                references_rewritten=references_rewritten,
                explanation=f"Transformation failed during edit application: {exc}",
                blocked_reason=str(exc),
            )

        explanation = f"Rewrote import of '{old_module}' to '{new_module}'."
        if references_rewritten > 0:
            explanation += f" Updated {references_rewritten} downstream reference(s)."
        elif bound_name_changed or path_changed:
            explanation += " (0 downstream references found; potential module import side-effects)."

        return ImportTransformationResult(
            modified_source=modified_source,
            edits=all_edits,
            safety=safety,
            fixability=FixabilityStatus.AUTOMATIC,
            bound_name_changed=bound_name_changed,
            references_rewritten=references_rewritten,
            explanation=explanation,
            warnings=dyn_warnings,
        )
