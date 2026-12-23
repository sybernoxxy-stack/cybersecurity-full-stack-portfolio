"""Tests for remediation plan generation."""

from httpsec_analyzer.models import HeaderFinding
from httpsec_analyzer.remediation import generate_remediation_plan


def make_finding(header, status, severity):
    return HeaderFinding(
        header=header,
        status=status,
        severity=severity,
        observed_value=None,
        expected_value="Expected configuration",
        description=f"{header} assessment",
        impact=f"{header} security impact",
        remediation=f"Configure {header} correctly",
    )


def test_remediation_excludes_passed_findings():
    findings = [
        make_finding(
            "Strict-Transport-Security",
            "PASS",
            "INFO",
        ),
        make_finding(
            "Content-Security-Policy",
            "MISSING",
            "HIGH",
        ),
    ]

    plan = generate_remediation_plan(findings)

    assert len(plan) == 1
    assert plan[0]["header"] == "Content-Security-Policy"


def test_remediation_prioritizes_high_before_medium():
    findings = [
        make_finding("Referrer-Policy", "MISSING", "LOW"),
        make_finding("Content-Security-Policy", "MISSING", "HIGH"),
        make_finding("X-Frame-Options", "WEAK", "MEDIUM"),
    ]

    plan = generate_remediation_plan(findings)

    assert [
        item["priority"] for item in plan
    ] == ["HIGH", "MEDIUM", "LOW"]


def test_remediation_contains_actionable_information():
    findings = [
        make_finding(
            "X-Content-Type-Options",
            "MISSING",
            "MEDIUM",
        )
    ]

    plan = generate_remediation_plan(findings)

    item = plan[0]

    assert item["header"] == "X-Content-Type-Options"
    assert item["priority"] == "MEDIUM"
    assert item["business_impact"]
    assert item["recommended_action"]


def test_empty_findings_produce_empty_plan():
    assert generate_remediation_plan([]) == []
