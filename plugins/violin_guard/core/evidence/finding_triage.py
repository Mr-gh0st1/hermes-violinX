"""Pre-submit triage lint for receipt-backed finding claims.

A finding that would die in human triage -- no replayable reproduction, no
business impact, no severity, or a malformed CVSS 4.0 vector -- must never be
recorded. ``triage_lint`` returns the hard errors that fail the submission
before anything is written, plus taxonomy warnings that are stored on the
finding but never block it. The claim is read, never mutated.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_MIN_REPRO_CHARS = 100
_MIN_IMPACT_CHARS = 20
_ONE_BUG_CWE_LIMIT = 2
_SEVERITIES = frozenset({"Critical", "High", "Medium", "Low", "Info"})
_STEP_ONE_RE = re.compile(r"^1\.", re.MULTILINE)
_STEP_TWO_RE = re.compile(r"^2\.", re.MULTILINE)


@dataclass(frozen=True)
class TriageResult:
    """Fail-closed triage verdict for one finding claim."""

    errors: tuple[str, ...]
    warnings: tuple[str, ...]

    def ok(self) -> bool:
        """True when the claim is recordable (no hard triage errors)."""
        return not self.errors


def _str_field(claim: dict[str, object], field: str) -> str:
    value = claim.get(field)
    return value if isinstance(value, str) else ""


def _str_list(claim: dict[str, object], field: str) -> list[str]:
    value = claim.get(field)
    if not isinstance(value, (list, tuple)):
        return []
    return [item for item in value if isinstance(item, str)]


def _normalized_title(title: str) -> str:
    """One finding per vulnerability: casefold with collapsed whitespace."""
    return " ".join(title.casefold().split())


def _same_title_warnings(claim: dict[str, object], existing_titles: list[str] | None) -> list[str]:
    title = _normalized_title(str(claim.get("title") or ""))
    if not title:
        return []
    if any(_normalized_title(str(existing)) == title for existing in existing_titles or []):
        return ["updating existing finding (same title)"]
    return []


def _taxonomy_present(claim: dict[str, object], field: str) -> bool:
    if field == "owasp_top10":
        value = claim.get(field)
        return isinstance(value, str) and bool(value.strip())
    return bool(_str_list(claim, field))


def triage_lint(claim: dict[str, object], existing_titles: list[str] | None = None) -> TriageResult:
    """Lint one validated finding claim the way human triage would.

    Hard errors (replayability, impact, severity, CVSS 4.0 format) fail the
    submission fail-closed; taxonomy warnings are reported but never block the
    record. A claim whose normalized title matches an existing finding updates
    that finding (one record per vulnerability) and only warns. ``claim`` is a
    plain dict of validated claim fields and is not mutated.
    """
    errors: list[str] = []
    warnings: list[str] = []

    repro = _str_field(claim, "repro")
    if len(repro) < _MIN_REPRO_CHARS:
        errors.append("repro must be at least 100 characters of replayable reproduction steps")
    if not (_STEP_ONE_RE.search(repro) and _STEP_TWO_RE.search(repro)):
        errors.append(
            'repro must contain at least two numbered steps (lines starting "1." and "2.")'
        )

    impact = _str_field(claim, "business_impact")
    if len(impact) < _MIN_IMPACT_CHARS:
        errors.append("business_impact must be at least 20 characters of concrete business impact")

    if _str_field(claim, "severity") not in _SEVERITIES:
        errors.append("severity must be one of: Critical, High, Medium, Low, Info")

    cvss4_vector = _str_field(claim, "cvss4_vector")
    if cvss4_vector and not cvss4_vector.startswith("CVSS:4"):
        errors.append("cvss4_vector must start with CVSS:4")

    warnings.extend(_same_title_warnings(claim, existing_titles))

    cwe = _str_list(claim, "cwe")
    if len(cwe) > _ONE_BUG_CWE_LIMIT:
        warnings.append(f"cwe lists {len(cwe)} entries; file one bug per finding")

    for field in ("cwe", "owasp_top10", "mitre_attack"):
        if not _taxonomy_present(claim, field):
            warnings.append(f"{field} is missing or empty")

    return TriageResult(errors=tuple(errors), warnings=tuple(warnings))


__all__ = ["TriageResult", "triage_lint"]
