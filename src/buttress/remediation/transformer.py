"""Compatibility facade for the AST-aware source code transformation engine.

Split into cohesive implementation modules while preserving the original
public import surface:

- :mod:`buttress.remediation.source_transformer` — low-level source-coordinate
  primitives (edit application, line/column math, import location/extraction).
- :mod:`buttress.remediation.semantic_import_transformer` — AST-driven import
  replacement, reference rewriting, and safety verification.

All classes previously importable from ``buttress.remediation.transformer`` are
re-exported here for backward compatibility.
"""

from __future__ import annotations

from buttress.remediation.semantic_import_transformer import (
    ImportTransformationResult,
    SemanticImportTransformer,
)
from buttress.remediation.source_transformer import (
    SourceCodeTransformer,
    SourceTransformationError,
)

__all__ = [
    "SourceCodeTransformer",
    "SourceTransformationError",
    "SemanticImportTransformer",
    "ImportTransformationResult",
]
