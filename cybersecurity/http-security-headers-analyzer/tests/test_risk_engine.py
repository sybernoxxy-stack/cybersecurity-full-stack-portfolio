"""Tests for the security risk scoring engine."""

from httpsec_analyzer.models import HeaderFinding
from httpsec_analyzer.risk_engine import calculate_risk


def make_finding(status, severity):
    return HeaderFinding(
        header="Test-Header",
        status=status,
        severity=severity,
        observed_value=None,
        expected_value="Expected configuration",
        description="Test finding",
        impact="Test impact",
        remediation="Test remediation",
    )


def test_no_findings_produces_informational_score():
    score, level = calculate_risk([])

    assert score == 0
    assert level == "INFORMATIONAL"


def test_pass_findings_do_not_increase_risk():
    findings = [
        make_finding("PASS", "INFO"),
        make_finding("INFO", "INFO"),
    ]

    score, level = calculate_risk(findings)

    assert score == 0
    assert level == "INFORMATIONAL"


def test_high_severity_adds_fifteen_points():
    findings = [
        make_finding("MISSING", "HIGH"),
    ]

    score, level = calculate_risk(findings)

    assert score == 15
    assert level == "LOW"


def test_medium_severity_adds_eight_points():
    findings = [
        make_finding("WEAK", "MEDIUM"),
    ]

    score, level = calculate_risk(findings)

    assert score == 8
    assert level == "LOW"


def test_critical_score_is_capped_at_one_hundred():
    findings = [
        make_finding("MISSING", "CRITICAL")
        for _ in range(5)
    ]

    score, level = calculate_risk(findings)

    assert score == 100
    assert level == "CRITICAL"


def test_risk_level_thresholds():
    test_cases = [
        (3, "LOW"),
        (40, "MEDIUM"),
        (70, "HIGH"),
        (90, "CRITICAL"),
    ]

    for points, expected_level in test_cases:
        findings = [
            make_finding("WEAK", "MEDIUM")
            for _ in range(points // 8)
        ]

        # Add the remaining points using LOW severity.
        remaining = points - (points // 8) * 8

        if remaining:
            findings.append(
                make_finding("WEAK", "LOW")
            )

        score, level = calculate_risk(findings)

        assert score == (
            (points // 8) * 8
            + (3 if remaining else 0)
        )

        assert level == expected_level
