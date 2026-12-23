"""Tests for security assessment report generation."""

import json

from httpsec_analyzer.models import HeaderFinding, ScanResult
from httpsec_analyzer.reporting import (
    build_report_data,
    write_csv_report,
    write_html_report,
    write_json_report,
)


def sample_result():
    result = ScanResult(
        target_url="https://example.com",
        final_url="https://example.com",
        status_code=200,
        risk_score=15,
        risk_level="LOW",
    )

    result.findings.append(
        HeaderFinding(
            header="Content-Security-Policy",
            status="MISSING",
            severity="HIGH",
            observed_value=None,
            expected_value="A restrictive policy",
            description="CSP is missing.",
            impact="Reduced browser-side content protection.",
            remediation="Configure an appropriate CSP.",
        )
    )

    return result


def test_build_report_data_contains_assessment():
    result = sample_result()

    data = build_report_data(result, [])

    assert data["assessment"]["target_url"] == "https://example.com"
    assert data["risk_summary"]["score"] == 15
    assert len(data["assessment"]["findings"]) == 1


def test_json_report_is_written(tmp_path):
    result = sample_result()
    data = build_report_data(result, [])

    output = tmp_path / "reports" / "report.json"

    write_json_report(data, output)

    assert output.exists()

    loaded = json.loads(output.read_text(encoding="utf-8"))

    assert loaded["risk_summary"]["level"] == "LOW"


def test_csv_report_is_written(tmp_path):
    result = sample_result()

    output = tmp_path / "reports" / "report.csv"

    write_csv_report(result, output)

    content = output.read_text(encoding="utf-8")

    assert output.exists()
    assert "Content-Security-Policy" in content
    assert "MISSING" in content


def test_html_report_is_written(tmp_path):
    result = sample_result()
    data = build_report_data(result, [])

    output = tmp_path / "reports" / "report.html"

    write_html_report(data, output)

    content = output.read_text(encoding="utf-8")

    assert output.exists()
    assert "HTTP Security Assessment Report" in content
    assert "Content-Security-Policy" in content


def test_html_report_escapes_untrusted_values(tmp_path):
    result = sample_result()

    result.findings[0].description = "<script>alert('test')</script>"

    data = build_report_data(result, [])

    output = tmp_path / "report.html"

    write_html_report(data, output)

    content = output.read_text(encoding="utf-8")

    assert "<script>alert('test')</script>" not in content
    assert "&lt;script&gt;" in content
