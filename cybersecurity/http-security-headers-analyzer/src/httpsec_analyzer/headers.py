"""Security header assessment rules."""

from httpsec_analyzer.models import HeaderFinding


def assess_headers(headers: dict[str, str]) -> list[HeaderFinding]:
    """Assess HTTP response security headers."""

    normalized = {
        key.lower(): value.strip()
        for key, value in headers.items()
    }

    findings = []

    def add(
        header: str,
        status: str,
        severity: str,
        observed: str | None,
        expected: str,
        description: str,
        impact: str,
        remediation: str,
    ) -> None:
        findings.append(
            HeaderFinding(
                header=header,
                status=status,
                severity=severity,
                observed_value=observed,
                expected_value=expected,
                description=description,
                impact=impact,
                remediation=remediation,
            )
        )

    # HTTP Strict Transport Security
    hsts = normalized.get("strict-transport-security")

    if hsts is None:
        add(
            "Strict-Transport-Security",
            "MISSING",
            "HIGH",
            None,
            "max-age of at least 31536000; includeSubDomains where appropriate",
            "HSTS is not configured.",
            "Users may be exposed to protocol downgrade or SSL-stripping attacks.",
            "Configure HSTS over HTTPS with an appropriate max-age. "
            "Validate all subdomains before enabling includeSubDomains.",
        )
    else:
        directives = {
            item.strip().lower()
            for item in hsts.split(";")
        }

        max_age = next(
            (
                item.split("=", 1)[1].strip()
                for item in directives
                if item.startswith("max-age=")
            ),
            None,
        )

        try:
            valid_max_age = (
                max_age is not None
                and int(max_age) >= 31536000
            )
        except ValueError:
            valid_max_age = False

        if valid_max_age:
            add(
                "Strict-Transport-Security",
                "PASS",
                "INFO",
                hsts,
                "max-age at least 31536000",
                "HSTS has an acceptable max-age.",
                "The browser is instructed to use HTTPS for the configured period.",
                "Maintain the policy and review subdomain coverage.",
            )
        else:
            add(
                "Strict-Transport-Security",
                "WEAK",
                "MEDIUM",
                hsts,
                "max-age at least 31536000",
                "HSTS is present but its max-age is missing, invalid, or too short.",
                "Protection against downgrade attacks may expire too soon.",
                "Set max-age to at least 31536000 after validating HTTPS deployment.",
            )

    # Content Security Policy
    csp = normalized.get("content-security-policy")

    if csp is None:
        add(
            "Content-Security-Policy",
            "MISSING",
            "HIGH",
            None,
            "A restrictive policy appropriate to the application",
            "Content Security Policy is not configured.",
            "The application has less browser-enforced protection against "
            "certain cross-site scripting and content-injection attacks.",
            "Deploy a tested CSP. Start with report-only mode where necessary, "
            "then enforce a policy tailored to the application.",
        )
    elif "unsafe-eval" in csp.lower():
        add(
            "Content-Security-Policy",
            "WEAK",
            "MEDIUM",
            csp,
            "Avoid unsafe-eval unless explicitly justified",
            "The CSP permits unsafe-eval.",
            "This weakens restrictions on dynamically evaluated scripts.",
            "Remove unsafe-eval where application compatibility permits.",
        )
    else:
        add(
            "Content-Security-Policy",
            "PRESENT",
            "INFO",
            csp,
            "A restrictive, application-specific policy",
            "A Content Security Policy is present. Its complete effectiveness "
            "requires policy-level review.",
            "A weak policy may still permit unsafe content execution.",
            "Review directives, sources, nonces, hashes, and reporting settings.",
        )

    # X-Content-Type-Options
    xcto = normalized.get("x-content-type-options")

    if xcto is None:
        add(
            "X-Content-Type-Options",
            "MISSING",
            "MEDIUM",
            None,
            "nosniff",
            "The X-Content-Type-Options header is missing.",
            "Browsers may perform MIME-type sniffing in situations where "
            "content types are ambiguous.",
            "Set X-Content-Type-Options: nosniff.",
        )
    elif xcto.lower() == "nosniff":
        add(
            "X-Content-Type-Options",
            "PASS",
            "INFO",
            xcto,
            "nosniff",
            "MIME sniffing protection is configured.",
            "Reduces risks associated with browser MIME-type sniffing.",
            "Keep the header configured.",
        )
    else:
        add(
            "X-Content-Type-Options",
            "WEAK",
            "MEDIUM",
            xcto,
            "nosniff",
            "The header has an unexpected value.",
            "The intended MIME sniffing protection may not be applied.",
            "Set the value to nosniff.",
        )

    # X-Frame-Options
    xfo = normalized.get("x-frame-options")

    if xfo is None:
        add(
            "X-Frame-Options",
            "MISSING",
            "MEDIUM",
            None,
            "DENY or SAMEORIGIN",
            "X-Frame-Options is missing.",
            "The application may be more exposed to clickjacking if "
            "framing is not restricted by CSP.",
            "Configure frame-ancestors in CSP. Use X-Frame-Options "
            "as a legacy-browser fallback where appropriate.",
        )
    elif xfo.upper() in {"DENY", "SAMEORIGIN"}:
        add(
            "X-Frame-Options",
            "PASS",
            "INFO",
            xfo,
            "DENY or SAMEORIGIN",
            "A recognized X-Frame-Options policy is configured.",
            "Helps restrict unauthorized framing in supporting browsers.",
            "Keep the policy aligned with legitimate framing requirements.",
        )
    else:
        add(
            "X-Frame-Options",
            "WEAK",
            "MEDIUM",
            xfo,
            "DENY or SAMEORIGIN",
            "The X-Frame-Options value is not a recognized policy.",
            "Framing restrictions may not work as intended.",
            "Use DENY or SAMEORIGIN, or configure CSP frame-ancestors.",
        )

    # Referrer Policy
    referrer = normalized.get("referrer-policy")

    if referrer is None:
        add(
            "Referrer-Policy",
            "MISSING",
            "LOW",
            None,
            "strict-origin-when-cross-origin or stricter",
            "Referrer-Policy is missing.",
            "URLs containing sensitive path or query information may be "
            "disclosed through referrer information.",
            "Configure a policy such as strict-origin-when-cross-origin.",
        )
    else:
        values = [
            item.strip().lower()
            for item in referrer.split(",")
        ]

        recognized = {
            "no-referrer",
            "no-referrer-when-downgrade",
            "origin",
            "origin-when-cross-origin",
            "same-origin",
            "strict-origin",
            "strict-origin-when-cross-origin",
            "unsafe-url",
        }

        if values and all(value in recognized for value in values):
            effective = values[-1]

            if effective == "unsafe-url":
                status = "WEAK"
                severity = "MEDIUM"
            else:
                status = "PRESENT"
                severity = "INFO"

            add(
                "Referrer-Policy",
                status,
                severity,
                referrer,
                "strict-origin-when-cross-origin or stricter",
                "A recognized Referrer-Policy is configured.",
                "The selected policy controls how much referrer information "
                "is shared with other destinations.",
                "Prefer strict-origin-when-cross-origin or a stricter "
                "policy where application requirements permit.",
            )
        else:
            add(
                "Referrer-Policy",
                "WEAK",
                "MEDIUM",
                referrer,
                "A recognized and appropriately restrictive policy",
                "The policy contains an unrecognized value.",
                "Browsers may ignore invalid policy values.",
                "Use a recognized Referrer-Policy value.",
            )

    # Permissions Policy
    permissions = normalized.get("permissions-policy")

    if permissions is None:
        add(
            "Permissions-Policy",
            "MISSING",
            "LOW",
            None,
            "Explicit restrictions for unnecessary browser features",
            "Permissions-Policy is missing.",
            "Browser features may remain available according to browser "
            "defaults and other applicable controls.",
            "Define an application-specific Permissions-Policy that "
            "restricts unnecessary features.",
        )
    else:
        add(
            "Permissions-Policy",
            "PRESENT",
            "INFO",
            permissions,
            "Explicit restrictions for unnecessary browser features",
            "Permissions-Policy is present. Its directives require review.",
            "Overly permissive directives may expose unnecessary browser features.",
            "Review each directive and restrict features not required by the application.",
        )

    return findings
