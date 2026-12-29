"""Raw source-coordinate surgical source code transformation engine.

Preserves exact formatting, indentation, docstrings, comments, line endings,
and encoding declarations. Never uses naive regular expression replacements.

This module owns the low-level source-coordinate transformation primitives
(edit application, line/column math, import-node location, and statement
extraction/removal). Semantic import-chain analysis lives in
:mod:`buttress.remediation.semantic_import_transformer`.
"""

from __future__ import annotations

import ast
import io
import re
import textwrap
import tokenize
from pathlib import Path
from typing import TYPE_CHECKING, Iterator, Optional, Sequence

from buttress.domain.exceptions import SourceAnalysisError
from buttress.remediation.conflicts import ConflictDetector
from buttress.remediation.models import FileEdit, FixabilityStatus
from buttress.remediation.rules.ast_utils import extract_imported_symbol

if TYPE_CHECKING:
    from buttress.remediation.semantic_import_transformer import ImportTransformationResult


class SourceTransformationError(SourceAnalysisError):
    """Raised when an AST source transformation cannot be safely applied or results in invalid syntax."""

    def __init__(self, message: str, file_path: Optional[str] = None, line: Optional[int] = None) -> None:
        super().__init__(message=message, error_code="TRANSFORMATION_FAILED", resource=file_path)
        self.file_path = file_path
        self.line = line


class SourceCodeTransformer:
    """Surgically edits Python source code using AST node coordinates."""

    @staticmethod
    def detect_line_ending(content: str) -> str:
        """Detect whether source uses Windows CRLF or POSIX LF line endings."""
        return "\r\n" if "\r\n" in content else "\n"

    @staticmethod
    def apply_edits(source: str, edits: Sequence[FileEdit]) -> str:
        """Apply a sequence of non-conflicting FileEdits in reverse order to preserve offsets."""
        if not edits:
            return source

        line_ending = SourceCodeTransformer.detect_line_ending(source)
        # Normalize to LF for manipulation, convert back at the end
        normalized = source.replace("\r\n", "\n")
        lines = normalized.split("\n")

        ordered_edits = ConflictDetector.order_file_edits(edits)

        for edit in ordered_edits:
            # 1-indexed to 0-indexed
            s_line = edit.start_line - 1
            e_line = edit.end_line - 1

            if s_line < 0 or s_line >= len(lines):
                raise SourceTransformationError(
                    f"Start line {edit.start_line} out of range (total lines: {len(lines)})",
                    file_path=str(edit.file_path),
                    line=edit.start_line,
                )
            if e_line < 0 or e_line >= len(lines):
                raise SourceTransformationError(
                    f"End line {edit.end_line} out of range (total lines: {len(lines)})",
                    file_path=str(edit.file_path),
                    line=edit.end_line,
                )

            # Extract line prefixes and suffixes
            before = lines[s_line][:edit.start_col]
            after = lines[e_line][edit.end_col:]

            replacement_text = edit.replacement.replace("\r\n", "\n")
            replacement_lines = replacement_text.split("\n")

            if len(replacement_lines) == 1:
                # Single line replacement
                new_line = before + replacement_lines[0] + after
                lines[s_line:e_line + 1] = [new_line]
            else:
                # Multi-line replacement
                first = before + replacement_lines[0]
                last = replacement_lines[-1] + after
                middle = replacement_lines[1:-1]
                lines[s_line:e_line + 1] = [first] + middle + [last]

        result = "\n".join(lines)

        if line_ending == "\r\n":
            result = result.replace("\n", "\r\n")

        # Syntax verification: Validate that the resulting source parses as valid Python AST
        try:
            ast.parse(result)
        except SyntaxError as exc:
            raise SourceTransformationError(
                f"Transformation produced invalid Python syntax: {exc.msg} at line {exc.lineno}",
                file_path=str(edits[0].file_path) if edits else None,
                line=exc.lineno,
            ) from exc

        return result

    @staticmethod
    def _byte_col_to_char_col(line: str, byte_col: Optional[int]) -> int:
        """Convert an AST UTF-8 byte column offset into a Python str character index."""
        if byte_col is None or byte_col <= 0:
            return 0
        encoded = line.encode("utf-8")
        clamped = min(byte_col, len(encoded))
        return len(encoded[:clamped].decode("utf-8", errors="ignore"))

    @staticmethod
    def _find_matching_alias(
        node: ast.Import | ast.ImportFrom,
        symbol: Optional[str],
        target_module: Optional[str] = None,
        message: Optional[str] = None,
    ) -> Optional[ast.alias]:
        """Match the target alias within an Import or ImportFrom AST node."""

        def _pick_alias(matches: list[ast.alias]) -> ast.alias:
            if symbol and len(matches) > 1:
                for alias in matches:
                    if alias.asname == symbol or alias.name == symbol:
                        return alias
            return matches[0]

        # 1. Prefer exact dotted/qualified module match before suffix match.
        if target_module:
            if isinstance(node, ast.Import):
                exact = [a for a in node.names if a.name == target_module]
                if exact:
                    return _pick_alias(exact)
                suffix = [
                    a for a in node.names if a.name.endswith("." + target_module)
                ]
                if suffix:
                    return _pick_alias(suffix)
            elif isinstance(node, ast.ImportFrom) and node.module:
                exact = [
                    a
                    for a in node.names
                    if f"{node.module}.{a.name}" == target_module
                ]
                if exact:
                    return _pick_alias(exact)
                if node.level > 0:
                    suffix = [
                        a
                        for a in node.names
                        if target_module.endswith(f".{node.module}.{a.name}")
                    ]
                    if suffix:
                        return _pick_alias(suffix)

        # 2. Prefer exact symbol/alias match before message or root-package fallback.
        if symbol:
            exact_sym = next(
                (a for a in node.names if a.asname == symbol or a.name == symbol),
                None,
            )
            if exact_sym is not None:
                return exact_sym

        # 3. Match exact quoted alias names from the finding message before root fallback.
        if message:
            msg_matches = [
                a
                for a in node.names
                if f"'{a.name}'" in message or (a.asname and f"'{a.asname}'" in message)
            ]
            if msg_matches:
                return _pick_alias(msg_matches)

        # 4. Preserve root-package fallback for dotted `import pkg.sub` statements.
        if not symbol or isinstance(node, ast.ImportFrom):
            return None

        return next(
            (
                a
                for a in node.names
                if not a.asname and a.name.split(".")[0] == symbol
            ),
            None,
        )

    @staticmethod
    def find_import_candidates_at_line(
        tree: ast.AST,
        target_line: int,
    ) -> list[ast.Import | ast.ImportFrom]:
        """Return all Import or ImportFrom AST nodes covering target_line in source order."""
        candidates: list[ast.Import | ast.ImportFrom] = []
        for node in ast.walk(tree):
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                end_lineno = getattr(node, "end_lineno", node.lineno)
                if node.lineno <= target_line <= end_lineno:
                    candidates.append(node)
        candidates.sort(key=lambda n: (n.lineno, n.col_offset))
        return candidates

    @staticmethod
    def _match_import_candidate_tiers(
        node: ast.Import | ast.ImportFrom,
        *,
        target_module: Optional[str] = None,
        target_symbol: Optional[str] = None,
        message: Optional[str] = None,
    ) -> tuple[int, list[str]] | None:
        """Return `(priority_tier, matched_local_symbols)` for a candidate import node.

        Lower tier numbers indicate higher specificity (1=explicit symbol,
        2=exact module/imported-path match, 3=message quote match, 4=module prefix/owner match).
        """
        t1: list[str] = []
        t2: list[str] = []
        t3: list[str] = []
        t4: list[str] = []

        if isinstance(node, ast.Import):
            for alias in node.names:
                bound = alias.asname or alias.name.split(".")[0]
                if target_symbol and (alias.asname == target_symbol or alias.name == target_symbol):
                    t1.append(bound)
                elif target_module and (
                    alias.name == target_module or alias.name.endswith("." + target_module)
                ):
                    t2.append(bound)
                elif message and (
                    f"'{alias.name}'" in message or (alias.asname and f"'{alias.asname}'" in message)
                ):
                    t3.append(bound)
                elif target_module and (
                    target_module.startswith(alias.name + ".")
                    or alias.name.startswith(target_module + ".")
                ):
                    t4.append(bound)
        else:
            leaf = target_module.split(".")[-1] if target_module else None
            for alias in node.names:
                bound = alias.asname or alias.name
                full_name = f"{node.module}.{alias.name}" if node.module else None
                if target_symbol and (alias.asname == target_symbol or alias.name == target_symbol):
                    t1.append(bound)
                elif target_module and (
                    (full_name is not None and full_name == target_module)
                    or (
                        full_name is not None
                        and node.level > 0
                        and target_module.endswith("." + full_name)
                    )
                    or (
                        node.module is None
                        and leaf is not None
                        and alias.name == leaf
                    )
                ):
                    t2.append(bound)
                elif message and (f"'{bound}'" in message or f"'{alias.name}'" in message):
                    t3.append(bound)
            if (
                not t1
                and not t2
                and not t3
                and target_module
                and node.module
                and (node.module == target_module or target_module.endswith("." + node.module))
                and len(node.names) == 1
            ):
                alias = node.names[0]
                t4.append(alias.asname or alias.name)

        for tier, syms in ((1, t1), (2, t2), (3, t3), (4, t4)):
            if syms:
                return tier, syms
        return None

    @staticmethod
    def _is_import_from_compatible_with_target(
        node: ast.ImportFrom,
        target_module: str,
    ) -> bool:
        """Return True if an ImportFrom node's module path is compatible with `target_module`."""
        if node.module is None:
            # `from . import db` names no package, so compare the imported name
            # with the last part of a qualified target such as `myapp.services.db`.
            if "." not in target_module:
                return True
            leaf = target_module.rsplit(".", 1)[-1]
            return any(a.name == leaf for a in node.names)
        if node.module == target_module:
            return True
        if any(f"{node.module}.{a.name}" == target_module for a in node.names):
            return True
        if node.level > 0 and (
            target_module.endswith("." + node.module)
            or any(target_module.endswith(f".{node.module}.{a.name}") for a in node.names)
        ):
            return True
        return False

    @staticmethod
    def resolve_import_target(
        tree: ast.AST,
        target_line: int,
        target_module: Optional[str] = None,
        target_symbol: Optional[str] = None,
        message: Optional[str] = None,
    ) -> tuple[Optional[ast.Import | ast.ImportFrom], Optional[str]]:
        """Resolve the unique `(import_node, local_symbol)` matching a finding on `target_line`.

        When a single import node exists on `target_line`, validates `ImportFrom` package paths
        against qualified `target_module` values before preserving `extract_imported_symbol()`
        resolution. When multiple import statements share `target_line` (e.g. semicolon-separated),
        selects the node and symbol only if they uniquely match the target; returns `(None, None)`
        when no candidate matches or when the match is ambiguous.
        """
        candidates = SourceCodeTransformer.find_import_candidates_at_line(tree, target_line)
        if not candidates:
            return None, None
        if len(candidates) == 1:
            node = candidates[0]
            if (
                isinstance(node, ast.ImportFrom)
                and target_module
                and not SourceCodeTransformer._is_import_from_compatible_with_target(
                    node, target_module
                )
            ):
                return None, None
            sym = extract_imported_symbol(
                node,
                target_line,
                target_module=target_module,
                target_symbol=target_symbol,
                message=message,
            )
            return node, sym

        best_tier: Optional[int] = None
        best_matches: list[tuple[ast.Import | ast.ImportFrom, str]] = []
        for cand in candidates:
            matched = SourceCodeTransformer._match_import_candidate_tiers(
                cand,
                target_module=target_module,
                target_symbol=target_symbol,
                message=message,
            )
            if matched is None:
                continue
            tier, syms = matched
            if best_tier is None or tier < best_tier:
                best_tier = tier
                best_matches = [(cand, s) for s in syms]
            elif tier == best_tier:
                best_matches.extend((cand, s) for s in syms)

        if len(best_matches) == 1:
            return best_matches[0]
        return None, None

    @staticmethod
    def find_import_node_at_line(
        tree: ast.AST,
        target_line: int,
        symbol: Optional[str] = None,
    ) -> Optional[ast.Import | ast.ImportFrom]:
        """Find the Import or ImportFrom AST node covering the specified line."""
        candidates = SourceCodeTransformer.find_import_candidates_at_line(tree, target_line)
        if not candidates:
            return None
        if symbol and len(candidates) > 1:
            for cand in candidates:
                if SourceCodeTransformer._find_matching_alias(cand, symbol) is not None:
                    return cand
        return candidates[0]

    @staticmethod
    def build_import_extraction_edit(
        lines: list[str],
        node: ast.Import | ast.ImportFrom,
        file_path: Path,
        symbol: Optional[str] = None,
        target_module: Optional[str] = None,
        message: Optional[str] = None,
    ) -> tuple[FileEdit, str, bool]:
        """Compute the edit to remove/split an import node and extract its standalone statement.

        Returns `(edit, extracted_stmt, is_full_line_delete)`.
        """
        start_line = node.lineno
        end_line = getattr(node, "end_lineno", start_line)
        first_line = lines[start_line - 1]
        last_line = lines[end_line - 1]
        start_col = SourceCodeTransformer._byte_col_to_char_col(
            first_line, node.col_offset
        )
        end_col_byte = getattr(node, "end_col_offset", None)
        end_col = (
            SourceCodeTransformer._byte_col_to_char_col(last_line, end_col_byte)
            if end_col_byte is not None
            else len(last_line)
        )

        # Case 1: Multi-alias split (ast.Import or ast.ImportFrom) removing/moving one symbol
        matching_alias = SourceCodeTransformer._find_matching_alias(
            node,
            symbol,
            target_module=target_module,
            message=message,
        )

        if matching_alias is not None and len(node.names) > 1:
            remaining_names = [
                (f"{a.name} as {a.asname}" if a.asname else a.name)
                for a in node.names
                if a != matching_alias
            ]
            sym_part = (
                f"{matching_alias.name} as {matching_alias.asname}"
                if matching_alias.asname
                else matching_alias.name
            )

            if isinstance(node, ast.ImportFrom):
                mod_str = ("." * (node.level or 0)) + (node.module or "")
                new_top_stmt = f"from {mod_str} import {', '.join(remaining_names)}"
                extracted_stmt = f"from {mod_str} import {sym_part}"
            else:
                new_top_stmt = f"import {', '.join(remaining_names)}"
                extracted_stmt = f"import {sym_part}"

            if start_line == end_line:
                orig_node_text = first_line[start_col:end_col]
            else:
                middle = lines[start_line : end_line - 1]
                orig_node_text = "\n".join(
                    [first_line[start_col:], *middle, last_line[:end_col]]
                )

            edit = FileEdit(
                file_path=file_path,
                start_line=start_line,
                start_col=start_col,
                end_line=end_line,
                end_col=end_col,
                replacement=new_top_stmt,
                original_text=orig_node_text,
            )
            return edit, extracted_stmt, False

        # Extract standalone import statement text cleanly (excluding semicolon siblings)
        if start_line == end_line:
            raw_node_text = first_line[start_col:end_col].strip()
        else:
            middle = lines[start_line : end_line - 1]
            combined = "\n".join(
                [(" " * start_col) + first_line[start_col:], *middle, last_line[:end_col]]
            )
            raw_node_text = textwrap.dedent(combined).strip()

        # Case 2: Semicolon-separated statements on start_line/end_line
        before = first_line[:start_col]
        after = last_line[end_col:]

        semi_after = re.match(r"\s*;\s*", after)
        has_stmt_after = False

        if semi_after:
            rest_after = after[semi_after.end() :].strip()
            has_stmt_after = bool(rest_after) and not rest_after.startswith("#")

        has_stmt_before = bool(before.strip())

        if has_stmt_before or has_stmt_after:
            del_start_col = start_col
            del_end_col = end_col

            if has_stmt_after and semi_after:
                # Consume the trailing '; ' so `import bad; x = 1`
                # or `a = 1; import bad; x = 2` cleans cleanly.
                del_end_col += semi_after.end()
            else:
                # No statement after: drop lone trailing ';' (preserving any '# comment')
                # and leading '; '
                if semi_after:
                    after_semi = after[semi_after.start() :]
                    lone_semi = re.match(r"\s*;", after_semi)
                    if lone_semi:
                        del_end_col += lone_semi.end()

                leading_semi = re.search(r"\s*;\s*$", before)
                if leading_semi:
                    del_start_col = leading_semi.start()

            orig_slice = (
                first_line[del_start_col:del_end_col]
                if start_line == end_line
                else "\n".join(
                    [
                        first_line[del_start_col:],
                        *lines[start_line : end_line - 1],
                        last_line[:del_end_col],
                    ]
                )
            )

            edit = FileEdit(
                file_path=file_path,
                start_line=start_line,
                start_col=del_start_col,
                end_line=end_line,
                end_col=del_end_col,
                replacement="",
                original_text=orig_slice,
            )
            return edit, raw_node_text, False

        # Case 3: Standalone import statement occupying full line(s)
        orig_text = "\n".join(lines[start_line - 1 : end_line])
        del_end_line = end_line + 1 if end_line < len(lines) else end_line
        del_end_col = 0 if end_line < len(lines) else len(last_line)

        edit = FileEdit(
            file_path=file_path,
            start_line=start_line,
            start_col=0,
            end_line=del_end_line,
            end_col=del_end_col,
            replacement="",
            original_text=orig_text,
        )
        return edit, raw_node_text, True

    @staticmethod
    def remove_import(
        file_path: Path,
        source: str,
        target_line: int,
        symbol: Optional[str] = None,
        *,
        target_module: Optional[str] = None,
        message: Optional[str] = None,
    ) -> tuple[str, list[FileEdit]]:
        """Remove an import statement or a specific imported symbol from an import statement."""
        tree = ast.parse(source)
        if target_module is not None or message is not None:
            node, resolved_sym = SourceCodeTransformer.resolve_import_target(
                tree,
                target_line,
                target_module=target_module,
                target_symbol=symbol,
                message=message,
            )
            symbol = resolved_sym or symbol
        else:
            node = SourceCodeTransformer.find_import_node_at_line(tree, target_line, symbol=symbol)
        if not node:
            raise SourceTransformationError(
                f"No matching import statement found at line {target_line}",
                file_path=str(file_path),
                line=target_line,
            )

        lines = source.replace("\r\n", "\n").split("\n")
        edit, _, _ = SourceCodeTransformer.build_import_extraction_edit(
            lines=lines,
            node=node,
            file_path=file_path,
            symbol=symbol,
            target_module=target_module,
            message=message,
        )
        modified = SourceCodeTransformer.apply_edits(source, [edit])
        return modified, [edit]

    @staticmethod
    def wrap_in_type_checking(
        file_path: Path,
        source: str,
        target_line: int,
        symbol: Optional[str] = None,
        *,
        target_module: Optional[str] = None,
        message: Optional[str] = None,
    ) -> tuple[str, list[FileEdit]]:
        """Wrap an import statement into an `if TYPE_CHECKING:` guard block."""
        tree = ast.parse(source)

        if target_module is not None or message is not None:
            node, resolved_sym = SourceCodeTransformer.resolve_import_target(
                tree,
                target_line,
                target_module=target_module,
                target_symbol=symbol,
                message=message,
            )
            symbol = resolved_sym or symbol
        else:
            node = SourceCodeTransformer.find_import_node_at_line(
                tree, target_line, symbol=symbol
            )

        if not node:
            raise SourceTransformationError(
                f"No matching import statement found at line {target_line}",
                file_path=str(file_path),
                line=target_line,
            )

        lines = source.replace("\r\n", "\n").split("\n")
        end_line = getattr(node, "end_lineno", node.lineno)
        module_body = tree.body

        # Identify the module docstring, if present.
        module_docstring_end: Optional[int] = None

        if (
            module_body
            and isinstance(module_body[0], ast.Expr)
            and isinstance(module_body[0].value, ast.Constant)
            and isinstance(module_body[0].value.value, str)
        ):
            module_docstring_end = getattr(
                module_body[0], "end_lineno", module_body[0].lineno
            )

        # Only direct module-level imports count as available bindings.
        top_level_imports = [
            statement
            for statement in module_body
            if isinstance(statement, (ast.Import, ast.ImportFrom))
        ]

        has_type_checking_import = False
        has_future_annotations = False
        existing_type_checking_if: Optional[ast.If] = None
        existing_tc_body_indent = "    "

        # Detect imports only at module level.
        for statement in module_body:
            if (
                isinstance(statement, ast.ImportFrom)
                and statement.module == "__future__"
            ):
                if any(
                    alias.name == "annotations"
                    for alias in statement.names
                ):
                    has_future_annotations = True

            elif (
                isinstance(statement, ast.ImportFrom)
                and statement.module == "typing"
            ):
                if any(
                    alias.name == "TYPE_CHECKING"
                    and alias.asname in (None, "TYPE_CHECKING")
                    for alias in statement.names
                ):
                    has_type_checking_import = True

        # Traverse module execution scope without entering functions or classes.
        def iter_module_scope_nodes(statement: ast.AST) -> Iterator[ast.AST]:
            yield statement

            if isinstance(
                statement,
                (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef),
            ):
                return

            for child in ast.iter_child_nodes(statement):
                yield from iter_module_scope_nodes(child)

        # Find an existing guard, including guards inside module-level
        # try/if/with blocks, but never function or class bodies.
        for top_level_statement in module_body:
            for n in iter_module_scope_nodes(top_level_statement):
                if not isinstance(n, ast.If):
                    continue

                is_tc = (
                    isinstance(n.test, ast.Name)
                    and n.test.id == "TYPE_CHECKING"
                ) or (
                    isinstance(n.test, ast.Attribute)
                    and n.test.attr == "TYPE_CHECKING"
                )

                if is_tc and n.body:
                    first_body = n.body[0]
                    first_prefix = lines[first_body.lineno - 1][
                        :first_body.col_offset
                    ]

                    # Skip inline suites.
                    if (
                        first_body.lineno != n.lineno
                        and not first_prefix.strip()
                    ):
                        existing_type_checking_if = n
                        existing_tc_body_indent = first_prefix

        # 1. Compute removal / split edit for the target import.
        primary_edit, extracted_stmt, is_full_delete = (
            SourceCodeTransformer.build_import_extraction_edit(
                lines=lines,
                node=node,
                file_path=file_path,
                symbol=symbol,
                target_module=target_module,
                message=message,
            )
        )

        edits: list[FileEdit] = [primary_edit]

        # Determine where a missing __future__ import belongs.
        insert_at = 1

        if not has_future_annotations:
            if module_docstring_end is not None:
                insert_at = module_docstring_end + 1
            else:
                while insert_at <= len(lines) and (
                    lines[insert_at - 1].startswith("#")
                    or not lines[insert_at - 1].strip()
                ):
                    insert_at += 1

        # 2. Build the extracted import statement.
        stmt_lines = extracted_stmt.splitlines() or [extracted_stmt]

        indented_import = "\n".join(
            "    " + line if line.strip() else ""
            for line in stmt_lines
        )

        if existing_type_checking_if:
            last_body_node = existing_type_checking_if.body[-1]
            insert_line = getattr(
                last_body_node, "end_lineno", last_body_node.lineno
            )

            # Preserve the exact existing indentation.
            body_import = "\n".join(
                existing_tc_body_indent + line if line.strip() else ""
                for line in stmt_lines
            )

            edits.append(
                FileEdit(
                    file_path=file_path,
                    start_line=insert_line,
                    start_col=len(lines[insert_line - 1]),
                    end_line=insert_line,
                    end_col=len(lines[insert_line - 1]),
                    replacement="\n" + body_import,
                    original_text="",
                )
            )

        else:
            tc_block = ""

            if not has_type_checking_import:
                tc_block += "from typing import TYPE_CHECKING\n\n"

            tc_block += f"if TYPE_CHECKING:\n{indented_import}\n"

            if not top_level_imports:
                # No top-level imports exist. Insert after the module
                # docstring/header, keeping __future__ before typing.
                module_block = tc_block

                if not has_future_annotations:
                    module_block = (
                        "from __future__ import annotations\n\n"
                        + module_block
                    )
                    has_future_annotations = True

                edits.append(
                    FileEdit(
                        file_path=file_path,
                        start_line=insert_at,
                        start_col=0,
                        end_line=insert_at,
                        end_col=0,
                        replacement=module_block,
                        original_text="",
                    )
                )

            else:
                last_import_line = max(
                    getattr(statement, "end_lineno", statement.lineno)
                    for statement in top_level_imports
                )

                if is_full_delete and last_import_line <= end_line:
                    # Replace the deleted final import with the new block.
                    at_eof = end_line >= len(lines)
                    prefix_future = ""

                    if (
                        not has_future_annotations
                        and node.lineno == insert_at
                    ):
                        prefix_future = (
                            "from __future__ import annotations\n\n"
                        )
                        has_future_annotations = True

                    elif node.lineno > insert_at:
                        prefix_future = "\n"

                    full_block = prefix_future + tc_block

                    edits[0] = FileEdit(
                        file_path=file_path,
                        start_line=primary_edit.start_line,
                        start_col=primary_edit.start_col,
                        end_line=primary_edit.end_line,
                        end_col=primary_edit.end_col,
                        replacement=(
                            full_block.rstrip("\n")
                            if at_eof
                            else full_block
                        ),
                        original_text=primary_edit.original_text,
                    )

                else:
                    # Append after the existing module-level imports.
                    edits.append(
                        FileEdit(
                            file_path=file_path,
                            start_line=last_import_line,
                            start_col=len(lines[last_import_line - 1]),
                            end_line=last_import_line,
                            end_col=len(lines[last_import_line - 1]),
                            replacement="\n\n" + tc_block.rstrip("\n"),
                            original_text="",
                        )
                    )

        # 3. Inject __future__ annotations if still missing.
        if not has_future_annotations and insert_at <= len(lines):
            future_prefix = (
                "from __future__ import annotations\n\n"
            )

            e0 = edits[0]

            e0_touches_insert = (
                e0.start_line <= insert_at <= e0.end_line
                and not (
                    e0.end_line == insert_at
                    and e0.end_col == 0
                )
            )

            if (
                e0_touches_insert
                and e0.start_line == insert_at
                and e0.start_col == 0
            ):
                if is_full_delete:
                    edits[0] = FileEdit(
                        file_path=e0.file_path,
                        start_line=e0.start_line,
                        start_col=0,
                        end_line=e0.end_line,
                        end_col=e0.end_col,
                        replacement=(
                            "from __future__ import annotations\n"
                        ),
                        original_text=e0.original_text,
                    )
                else:
                    edits[0] = FileEdit(
                        file_path=e0.file_path,
                        start_line=e0.start_line,
                        start_col=0,
                        end_line=e0.end_line,
                        end_col=e0.end_col,
                        replacement=future_prefix + e0.replacement,
                        original_text=e0.original_text,
                    )

            else:
                edits.append(
                    FileEdit(
                        file_path=file_path,
                        start_line=insert_at,
                        start_col=0,
                        end_line=insert_at,
                        end_col=0,
                        replacement=future_prefix,
                        original_text="",
                    )
                )

        modified = SourceCodeTransformer.apply_edits(source, edits)
        return modified, edits

    @staticmethod
    def replace_module_target(
        file_path: Path,
        source: str,
        target_line: int,
        old_module: str,
        new_module: str,
    ) -> tuple[str, list[FileEdit]]:
        """Replace the imported module name with a designated alternative module."""
        from buttress.remediation.semantic_import_transformer import (
            SemanticImportTransformer,
        )

        result = SemanticImportTransformer.transform(
            file_path=file_path,
            source=source,
            target_line=target_line,
            old_module=old_module,
            new_module=new_module,
            strict_match=False,
        )
        if result.fixability == FixabilityStatus.BLOCKED:
            raise SourceTransformationError(
                result.explanation,
                file_path=str(file_path),
                line=target_line,
            )
        return result.modified_source, result.edits

    @staticmethod
    def transform_import_semantically(
        file_path: Path,
        source: str,
        target_line: int,
        old_module: str,
        new_module: str,
        symbol: Optional[str] = None,
        new_symbol: Optional[str] = None,
        project_root: Optional[Path] = None,
        rewrite_references: bool = True,
    ) -> "ImportTransformationResult":
        """Surgically and semantically transform an import at exact location with AST reference analysis."""
        from buttress.remediation.semantic_import_transformer import (
            SemanticImportTransformer,
        )

        return SemanticImportTransformer.transform(
            file_path=file_path,
            source=source,
            target_line=target_line,
            old_module=old_module,
            new_module=new_module,
            symbol=symbol,
            new_symbol=new_symbol,
            project_root=project_root,
            rewrite_references=rewrite_references,
            strict_match=True,
        )

    @staticmethod
    def remove_ignore_comment(
        file_path: Path,
        source: str,
        target_line: int,
    ) -> tuple[str, list[FileEdit]]:
        """Remove a stale or unmatched '# buttress: ignore' comment from the line."""
        lines = source.replace("\r\n", "\n").split("\n")
        if target_line < 1 or target_line > len(lines):
            raise SourceTransformationError(
                f"Line {target_line} out of range (total lines: {len(lines)})",
                file_path=str(file_path),
                line=target_line,
            )

        line_text = lines[target_line - 1]
        # Tokenize from the start so multiline strings retain their context.
        try:
            for token in tokenize.generate_tokens(io.StringIO(source).readline):
                if token.start[0] > target_line:
                    return source, []
                if token.start[0] == target_line and token.type == tokenize.COMMENT:
                    break
            else:
                return source, []
        except (tokenize.TokenError, IndentationError):
            return source, []

        match = re.search(r"#\s*buttress:\s*ignore\b(?:\[[^\]]*\])?", token.string)
        if not match:
            return source, []

        # Keep subsequent tool directives, but consume issue references such as #123.
        suffix = re.search(
            r"(?<!\S)#\s*(?:noqa\b|nosec\b|[a-z][\w-]*\s*:)",
            token.string[match.end():],
            re.IGNORECASE,
        )
        directive_col = token.start[1] + match.start()
        start_col = len(line_text[:directive_col].rstrip())

        if start_col == 0 and suffix is None:
            edit = FileEdit(
                file_path=file_path,
                start_line=target_line,
                start_col=0,
                end_line=target_line + 1 if target_line < len(lines) else target_line,
                end_col=0 if target_line < len(lines) else len(line_text),
                replacement="",
                original_text=line_text,
            )
        else:
            end_col = len(line_text)
            replacement = ""
            if suffix is not None:
                end_col = token.start[1] + match.end() + suffix.start()
                if start_col == 0:
                    start_col = directive_col  # Keep indentation on a comment-only line.
                else:
                    replacement = "  "

            edit = FileEdit(
                file_path=file_path,
                start_line=target_line,
                start_col=start_col,
                end_line=target_line,
                end_col=end_col,
                replacement=replacement,
                original_text=line_text[start_col:end_col],
            )

        modified = SourceCodeTransformer.apply_edits(source, [edit])
        return modified, [edit]
