"""Remediation planning for HTTP security findings."""

from httpsec_analyzer.models import HeaderFinding


PRIORITY_ORDER = {
    "CRITICAL": 1,
    "HIGH": 2,
    "MEDIUM": 3,
    "LOW": 4,
    "INFO": 5,
}


def generate_remediation_plan(
    findings: list[HeaderFinding],
) -> list[dict[str, str]]:
    """
    Generate a prioritized remediation plan.

    Only findings that are not marked PASS or INFO are included.
    """

    remediation_items = []

    for finding in findings:
        if finding.status.upper() in {"PASS", "INFO"}:
            continue

        remediation_items.append(
            {
                "header": finding.header,
                "priority": finding.severity.upper(),
                "description": finding.description,
                "business_impact": finding.impact,
                "recommended_action": finding.remediation,
            }
        )

    remediation_items.sort(
        key=lambda item: PRIORITY_ORDER.get(
            item["priority"],
            99,
        )
    )

    return remediation_items
