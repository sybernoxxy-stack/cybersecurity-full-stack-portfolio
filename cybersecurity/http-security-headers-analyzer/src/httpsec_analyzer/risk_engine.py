"""Risk scoring engine for HTTP security findings."""

from httpsec_analyzer.models import HeaderFinding


SEVERITY_WEIGHTS = {
    "CRITICAL": 25,
    "HIGH": 15,
    "MEDIUM": 8,
    "LOW": 3,
    "INFO": 0,
}


def calculate_risk(findings: list[HeaderFinding]) -> tuple[int, str]:
    """
    Calculate a normalized risk score from 0 to 100.

    Passing findings do not increase the risk score.
    Scores are capped at 100.
    """

    total = 0

    for finding in findings:
        if finding.status.upper() in {"PASS", "INFO"}:
            continue

        severity = finding.severity.upper()
        total += SEVERITY_WEIGHTS.get(severity, 0)

    score = min(total, 100)

    if score >= 90:
        level = "CRITICAL"
    elif score >= 70:
        level = "HIGH"
    elif score >= 40:
        level = "MEDIUM"
    elif score >= 1:
        level = "LOW"
    else:
        level = "INFORMATIONAL"

    return score, level
