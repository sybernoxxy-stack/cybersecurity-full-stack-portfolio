"""Tests for HTTP security header assessment."""

from httpsec_analyzer.headers import assess_headers


def test_missing_security_headers_are_detected():
    findings = assess_headers({})

    assert len(findings) == 7
    assert all(
        finding.status == "MISSING"
        for finding in findings
    )


def test_valid_hsts_is_accepted():
    findings = assess_headers({
        "Strict-Transport-Security": "max-age=31536000"
    })

    hsts = next(
        finding for finding in findings
        if finding.header == "Strict-Transport-Security"
    )

    assert hsts.status == "PASS"


def test_short_hsts_max_age_is_flagged():
    findings = assess_headers({
        "Strict-Transport-Security": "max-age=3600"
    })

    hsts = next(
        finding for finding in findings
        if finding.header == "Strict-Transport-Security"
    )

    assert hsts.status == "WEAK"
    assert hsts.severity == "MEDIUM"


def test_unsafe_eval_in_csp_is_flagged():
    findings = assess_headers({
        "Content-Security-Policy": "default-src 'self'; script-src 'unsafe-eval'"
    })

    csp = next(
        finding for finding in findings
        if finding.header == "Content-Security-Policy"
    )

    assert csp.status == "WEAK"


def test_valid_content_type_options_passes():
    findings = assess_headers({
        "X-Content-Type-Options": "nosniff"
    })

    xcto = next(
        finding for finding in findings
        if finding.header == "X-Content-Type-Options"
    )

    assert xcto.status == "PASS"


def test_invalid_frame_options_is_flagged():
    findings = assess_headers({
        "X-Frame-Options": "ALLOW-FROM https://example.com"
    })

    xfo = next(
        finding for finding in findings
        if finding.header == "X-Frame-Options"
    )

    assert xfo.status == "WEAK"


def test_unsafe_referrer_policy_is_flagged():
    findings = assess_headers({
        "Referrer-Policy": "unsafe-url"
    })

    referrer = next(
        finding for finding in findings
        if finding.header == "Referrer-Policy"
    )

    assert referrer.status == "WEAK"
    assert referrer.severity == "MEDIUM"


def test_header_names_are_case_insensitive():
    findings = assess_headers({
        "STRICT-TRANSPORT-SECURITY": "max-age=31536000",
        "X-CONTENT-TYPE-OPTIONS": "nosniff",
    })

    hsts = next(
        finding for finding in findings
        if finding.header == "Strict-Transport-Security"
    )

    xcto = next(
        finding for finding in findings
        if finding.header == "X-Content-Type-Options"
    )

    assert hsts.status == "PASS"
    assert xcto.status == "PASS"
