"""Data models used by the HTTP security headers analyzer."""

from dataclasses import dataclass, field
from typing import Any


@dataclass
class HeaderFinding:
    """Represents an individual security header assessment."""

    header: str
    status: str
    severity: str
    observed_value: str | None
    expected_value: str
    description: str
    impact: str
    remediation: str
    references: list[str] = field(default_factory=list)


@dataclass
class ScanResult:
    """Stores the results of a target assessment."""

    target_url: str
    final_url: str | None = None
    status_code: int | None = None
    redirects: list[str] = field(default_factory=list)
    headers: dict[str, str] = field(default_factory=dict)
    findings: list[HeaderFinding] = field(default_factory=list)
    cookies: list[dict[str, Any]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    started_at: str | None = None
    completed_at: str | None = None
    duration_seconds: float = 0.0
    risk_score: int = 0
    risk_level: str = "UNKNOWN"
