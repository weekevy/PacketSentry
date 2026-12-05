"""LLM review verdict helpers shared by the interactive shell."""

from __future__ import annotations

from ..config.models import Severity, severity_rank
from ..llm.base import LLMAnalysis


def is_suspicious(analysis: LLMAnalysis) -> bool:
    """Return True when an LLM review analysis should be surfaced as a finding.

    Mirrors the conservative gating used by the live review loop: explicit
    "nothing suspicious" language, empty evidence, or low confidence suppress
    the finding.
    """

    summary = analysis.summary.lower()
    if any(
        phrase in summary
        for phrase in (
            "no suspicious",
            "nothing suspicious",
            "not suspicious",
            "no evidence",
        )
    ):
        return False
    if not analysis.evidence or analysis.confidence < 0.5:
        return False
    return (
        severity_rank(analysis.severity) >= severity_rank(Severity.MEDIUM)
        or analysis.confidence >= 0.7
    )
