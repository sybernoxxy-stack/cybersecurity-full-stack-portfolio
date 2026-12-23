"""Enterprise security assessment report generation."""

import csv
import json
import html
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from httpsec_analyzer.models import ScanResult


def build_report_data(
    result: ScanResult,
    remediation_plan: list[dict[str, str]],
) -> dict:
    """Build a serializable report structure."""

    return {
        "report_metadata": {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "tool": "Sybernoxxy HTTP Security Headers Analyzer",
            "version": "1.0.0",
        },
        "assessment": asdict(result),
        "risk_summary": {
            "score": result.risk_score,
            "level": result.risk_level,
        },
        "remediation_plan": remediation_plan,
    }


def write_json_report(data: dict, output_path: Path) -> None:
    """Write a JSON assessment report."""

    output_path.parent.mkdir(parents=True, exist_ok=True)

    with output_path.open("w", encoding="utf-8") as file:
        json.dump(data, file, indent=4, ensure_ascii=False)


def write_csv_report(result: ScanResult, output_path: Path) -> None:
    """Write individual findings to CSV."""

    output_path.parent.mkdir(parents=True, exist_ok=True)

    fieldnames = [
        "header",
        "status",
        "severity",
        "observed_value",
        "expected_value",
        "description",
        "impact",
        "remediation",
    ]

    with output_path.open(
        "w",
        newline="",
        encoding="utf-8",
    ) as file:
        writer = csv.DictWriter(file, fieldnames=fieldnames)

        writer.writeheader()

        for finding in result.findings:
            writer.writerow(asdict(finding))


def write_html_report(data: dict, output_path: Path) -> None:
    """Generate a self-contained HTML assessment report."""

    output_path.parent.mkdir(parents=True, exist_ok=True)

    assessment = data["assessment"]
    risk = data["risk_summary"]

    finding_rows = []

    for finding in assessment["findings"]:
        finding_rows.append(
            f"""
            <tr>
                <td>{html.escape(str(finding["header"]))}</td>
                <td>{html.escape(str(finding["status"]))}</td>
                <td>{html.escape(str(finding["severity"]))}</td>
                <td>{html.escape(str(finding["description"]))}</td>
                <td>{html.escape(str(finding["impact"]))}</td>
                <td>{html.escape(str(finding["remediation"]))}</td>
            </tr>
            """
        )

    remediation_rows = []

    for item in data["remediation_plan"]:
        remediation_rows.append(
            f"""
            <tr>
                <td>{html.escape(item["priority"])}</td>
                <td>{html.escape(item["header"])}</td>
                <td>{html.escape(item["recommended_action"])}</td>
            </tr>
            """
        )

    errors = assessment.get("errors", [])

    error_html = ""

    if errors:
        error_html = (
            "<h2>Assessment Errors</h2><ul>"
            + "".join(
                f"<li>{html.escape(str(error))}</li>"
                for error in errors
            )
            + "</ul>"
        )

    document = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>HTTP Security Assessment Report</title>
<style>
body {{
    font-family: Arial, sans-serif;
    margin: 30px;
    color: #222;
    line-height: 1.5;
}}
h1, h2 {{ color: #17365d; }}
table {{
    width: 100%;
    border-collapse: collapse;
    margin-bottom: 25px;
}}
th, td {{
    border: 1px solid #ccc;
    padding: 10px;
    text-align: left;
    vertical-align: top;
}}
th {{ background: #eaf0f6; }}
.summary {{
    padding: 15px;
    border: 1px solid #ccc;
    margin-bottom: 20px;
}}
.warning {{
    color: #8a3b00;
    font-weight: bold;
}}
</style>
</head>
<body>

<h1>HTTP Security Assessment Report</h1>

<div class="summary">
<p><strong>Target:</strong>
{html.escape(str(assessment["target_url"]))}</p>

<p><strong>Final URL:</strong>
{html.escape(str(assessment.get("final_url") or "Unavailable"))}</p>

<p><strong>HTTP Status:</strong>
{html.escape(str(assessment.get("status_code") or "Unavailable"))}</p>

<p><strong>Risk Score:</strong> {risk["score"]}/100</p>

<p><strong>Risk Level:</strong>
{html.escape(str(risk["level"]))}</p>

<p><strong>Duration:</strong>
{assessment["duration_seconds"]} seconds</p>
</div>

<h2>Security Findings</h2>

<table>
<thead>
<tr>
<th>Header</th>
<th>Status</th>
<th>Severity</th>
<th>Description</th>
<th>Business Impact</th>
<th>Remediation</th>
</tr>
</thead>
<tbody>
{"".join(finding_rows)}
</tbody>
</table>

<h2>Prioritized Remediation Plan</h2>

<table>
<thead>
<tr>
<th>Priority</th>
<th>Header</th>
<th>Recommended Action</th>
</tr>
</thead>
<tbody>
{"".join(remediation_rows)}
</tbody>
</table>

{error_html}

<p class="warning">
This report evaluates observed HTTP response configuration.
It does not establish that an application is free from vulnerabilities.
</p>

</body>
</html>
"""

    output_path.write_text(document, encoding="utf-8")
