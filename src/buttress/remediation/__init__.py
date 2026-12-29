"""Buttress One-Click Architecture Auto-Remediation Subsystem.

Provides automated, safe, preview-first repair of architectural violations.
"""

from buttress.remediation.models import (
    FileEdit,
    FixabilityStatus,
    RemediationDiff,
    RemediationOption,
    RemediationPlan,
    RemediationProposal,
    RemediationScope,
    SafetyClassification,
    TransactionRecord,
    VerificationResult,
    VerificationStatus,
)
from buttress.remediation.transformer import (
    ImportTransformationResult,
    SemanticImportTransformer,
    SourceCodeTransformer,
    SourceTransformationError,
)

__all__ = [
    "FileEdit",
    "FixabilityStatus",
    "RemediationDiff",
    "RemediationOption",
    "RemediationPlan",
    "RemediationProposal",
    "RemediationScope",
    "SafetyClassification",
    "TransactionRecord",
    "VerificationResult",
    "VerificationStatus",
    "SourceCodeTransformer",
    "SemanticImportTransformer",
    "SourceTransformationError",
    "ImportTransformationResult",
]
