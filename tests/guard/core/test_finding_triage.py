"""Pre-submit triage lint: hard errors fail closed, taxonomy warnings never block."""

import copy
from pathlib import Path

from plugins.violin_guard.core.evidence.finding_triage import (
    TriageResult,
    triage_lint,
)

_REPRO = (
    "1. Open a session with the low-privilege account and send the GET request for "
    "the other tenant's order id exactly as captured in the signed receipt.\n"
    "2. Observe the other tenant's order payload in the response, then re-run the "
    "request to confirm the unauthorized access repeats."
)


def _claim(**overrides: object) -> dict[str, object]:
    claim: dict[str, object] = {
        "title": "IDOR on order lookup",
        "severity": "High",
        "summary": "Order lookup returns another tenant's order.",
        "repro": _REPRO,
        "business_impact": "An attacker can read order data belonging to other tenants.",
        "cwe": ["CWE-639"],
        "owasp_top10": "A01",
        "mitre_attack": ["T1190"],
        "wstg": ["4.4.1"],
        "cvss4_vector": "",
        "epss": None,
        "kev": False,
        "program": "",
    }
    claim.update(overrides)
    return claim


def test_valid_claim_passes(tmp_path: Path) -> None:
    result = triage_lint(_claim())
    assert result.ok()
    assert result.errors == ()
    assert result.warnings == ()


def test_missing_repro_errors(tmp_path: Path) -> None:
    claim = _claim()
    del claim["repro"]
    result = triage_lint(claim)
    assert not result.ok()
    assert any("repro" in error for error in result.errors)

    result = triage_lint(_claim(repro=""))
    assert not result.ok()
    assert any("repro" in error for error in result.errors)


def test_single_step_repro_errors(tmp_path: Path) -> None:
    single_step = (
        "1. Open a session with the low-privilege account and send the GET request "
        "for the other tenant's order id exactly as captured in the signed receipt."
    )
    assert len(single_step) >= 100
    result = triage_lint(_claim(repro=single_step))
    assert not result.ok()
    assert len(result.errors) == 1
    assert "numbered steps" in result.errors[0]


def test_short_impact_errors(tmp_path: Path) -> None:
    result = triage_lint(_claim(business_impact="too short"))
    assert not result.ok()
    assert any("business_impact" in error for error in result.errors)

    claim = _claim()
    del claim["business_impact"]
    assert not triage_lint(claim).ok()


def test_bad_severity_errors(tmp_path: Path) -> None:
    for severity in ("high", "urgent", ""):
        result = triage_lint(_claim(severity=severity))
        assert not result.ok(), severity
        assert any("severity" in error for error in result.errors)


def test_malformed_cvss4_errors(tmp_path: Path) -> None:
    result = triage_lint(_claim(cvss4_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"))
    assert not result.ok()
    assert any("cvss4_vector" in error for error in result.errors)

    valid = triage_lint(
        _claim(cvss4_vector="CVSS:4/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N")
    )
    assert valid.ok()


def test_same_title_is_warning_not_error() -> None:
    # Casefold + whitespace-collapse: the claim title matches the existing one.
    result = triage_lint(
        _claim(title="  idor   on   ORDER  lookup "),
        existing_titles=["IDOR on order lookup"],
    )
    assert result.ok() is True
    assert result.errors == ()
    assert len(result.warnings) == 1
    assert "updating existing finding (same title)" in result.warnings[0]


def test_multi_cwe_warns_not_blocks(tmp_path: Path) -> None:
    result = triage_lint(_claim(cwe=["CWE-79", "CWE-89", "CWE-918"]))
    assert result.ok()
    assert result.errors == ()
    assert any("cwe" in warning for warning in result.warnings)


def test_missing_taxonomy_warns_not_blocks(tmp_path: Path) -> None:
    result = triage_lint(_claim(cwe=[], owasp_top10="", mitre_attack=[]))
    assert result.ok()
    assert result.errors == ()
    joined = " | ".join(result.warnings)
    assert "cwe is missing or empty" in joined
    assert "owasp_top10 is missing or empty" in joined
    assert "mitre_attack is missing or empty" in joined


def test_claim_not_mutated(tmp_path: Path) -> None:
    claim = _claim(cwe=["CWE-639"], mitre_attack=["T1190", "T1556-001"])
    snapshot = copy.deepcopy(claim)
    triage_lint(claim)
    assert claim == snapshot


def test_missing_business_impact_errors(tmp_path: Path) -> None:
    result = triage_lint(_claim(business_impact=""))
    assert not result.ok()
    assert any("business_impact" in error for error in result.errors)


def test_no_existing_titles_default() -> None:
    result = triage_lint(_claim())
    assert result.ok()
    assert result.errors == ()
    assert result.warnings == ()


def test_ok_reports_only_errors(tmp_path: Path) -> None:
    assert TriageResult((), ("cwe is missing or empty",)).ok()
    assert not TriageResult(
        ("severity must be one of: critical, high, medium, low, info",), ()
    ).ok()
