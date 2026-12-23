"""Tests for HTTP scanner input validation and response handling."""

from unittest.mock import Mock, patch

import requests

from httpsec_analyzer.scanner import (
    create_session,
    scan_target,
    validate_target,
)


def test_validate_target_adds_https():
    assert (
        validate_target("example.com")
        == "https://example.com"
    )


def test_validate_target_accepts_http():
    assert (
        validate_target("http://example.com")
        == "http://example.com"
    )


def test_validate_target_rejects_unsupported_scheme():
    try:
        validate_target("ftp://example.com")
        assert False, "Expected ValueError"
    except ValueError:
        pass


def test_validate_target_rejects_empty_input():
    try:
        validate_target(" ")
        assert False, "Expected ValueError"
    except ValueError:
        pass


def test_validate_target_rejects_embedded_credentials():
    try:
        validate_target("https://user:password@example.com")
        assert False, "Expected ValueError"
    except ValueError:
        pass


def test_create_session_sets_user_agent():
    session = create_session({
        "user_agent": "Security-Test-Agent",
        "retries": 0,
    })

    try:
        assert (
            session.headers["User-Agent"]
            == "Security-Test-Agent"
        )
    finally:
        session.close()


@patch("httpsec_analyzer.scanner.create_session")
def test_scan_target_collects_response_headers(mock_create_session):
    response = Mock()

    response.history = []
    response.url = "https://example.com"
    response.status_code = 200
    response.headers = {
        "Strict-Transport-Security": "max-age=31536000",
        "X-Content-Type-Options": "nosniff",
    }
    response.cookies = []
    response.close = Mock()

    session = Mock()
    session.get.return_value = response

    mock_create_session.return_value = session

    result = scan_target(
        "https://example.com",
        {
            "timeout": 10,
            "max_redirects": 10,
            "verify_tls": True,
        },
    )

    assert result.status_code == 200
    assert result.final_url == "https://example.com"
    assert (
        result.headers["Strict-Transport-Security"]
        == "max-age=31536000"
    )
    assert result.errors == []

    session.close.assert_called_once()
    response.close.assert_called_once()


@patch("httpsec_analyzer.scanner.create_session")
def test_scan_target_handles_timeout(mock_create_session):
    session = Mock()

    session.get.side_effect = requests.exceptions.Timeout()

    mock_create_session.return_value = session

    result = scan_target(
        "https://example.com",
        {
            "timeout": 2,
            "max_redirects": 5,
            "verify_tls": True,
        },
    )

    assert result.status_code is None
    assert len(result.errors) == 1
    assert "timeout" in result.errors[0].lower()

    session.close.assert_called_once()
