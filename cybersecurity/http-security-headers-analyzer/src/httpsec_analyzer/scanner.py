"""HTTP scanning and response collection."""

from datetime import datetime, timezone
from urllib.parse import urlparse

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from httpsec_analyzer.models import ScanResult


def validate_target(target: str) -> str:
    """Validate and normalize an HTTP or HTTPS target."""

    if not isinstance(target, str) or not target.strip():
        raise ValueError("Target URL cannot be empty.")

    target = target.strip()

    if "://" not in target:
        target = f"https://{target}"

    parsed = urlparse(target)

    if parsed.scheme not in {"http", "https"}:
        raise ValueError("Only HTTP and HTTPS targets are supported.")

    if not parsed.hostname:
        raise ValueError("Target URL must contain a valid hostname.")

    if parsed.username or parsed.password:
        raise ValueError("Credentials must not be embedded in target URLs.")

    if parsed.fragment:
        target = target.split("#", 1)[0]

    return target


def create_session(config: dict) -> requests.Session:
    """Create an HTTP session with controlled retry behaviour."""

    session = requests.Session()

    retry_count = max(0, int(config.get("retries", 2)))
    backoff = max(0.0, float(config.get("retry_backoff", 0.5)))

    retry_policy = Retry(
        total=retry_count,
        connect=retry_count,
        read=retry_count,
        status=retry_count,
        backoff_factor=backoff,
        status_forcelist=[429, 500, 502, 503, 504],
        allowed_methods=frozenset({"GET", "HEAD"}),
        raise_on_status=False,
    )

    adapter = HTTPAdapter(max_retries=retry_policy)

    session.mount("http://", adapter)
    session.mount("https://", adapter)

    session.headers.update(
        {
            "User-Agent": config.get(
                "user_agent",
                "Sybernoxxy-HTTP-Security-Analyzer/1.0",
            ),
            "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
        }
    )

    return session


def scan_target(target: str, config: dict) -> ScanResult:
    """Retrieve an HTTP response and collect its security metadata."""

    target = validate_target(target)

    result = ScanResult(
        target_url=target,
        started_at=datetime.now(timezone.utc).isoformat(),
    )

    timeout = max(1, int(config.get("timeout", 10)))
    max_redirects = max(0, int(config.get("max_redirects", 10)))
    verify_tls = bool(config.get("verify_tls", True))

    session = create_session(config)

    try:
        response = session.get(
            target,
            timeout=timeout,
            allow_redirects=True,
            verify=verify_tls,
            stream=True,
        )

        if len(response.history) > max_redirects:
            response.close()
            raise requests.TooManyRedirects(
                "Redirect limit exceeded."
            )

        result.final_url = response.url
        result.status_code = response.status_code

        result.redirects = [
            item.url for item in response.history
        ]

        result.redirects.append(response.url)

        # requests combines response headers into a case-insensitive mapping.
        # Preserve their values as strings for the assessment engine.
        result.headers = dict(response.headers)

        result.cookies = [
            {
                "name": cookie.name,
                "secure": cookie.secure,
                "httponly": cookie.has_nonstandard_attr("HttpOnly")
                or "httponly" in cookie._rest,
                "samesite": cookie._rest.get("SameSite"),
            }
            for cookie in response.cookies
        ]

        response.close()

    except requests.exceptions.SSLError:
        result.errors.append(
            "TLS certificate verification failed. "
            "Review the certificate chain and hostname."
        )

    except requests.exceptions.Timeout:
        result.errors.append(
            "The target did not respond within the configured timeout."
        )

    except requests.exceptions.TooManyRedirects:
        result.errors.append(
            "The target exceeded the configured redirect limit."
        )

    except requests.exceptions.RequestException as exc:
        result.errors.append(
            f"HTTP request failed: {type(exc).__name__}"
        )

    finally:
        session.close()
        result.completed_at = datetime.now(timezone.utc).isoformat()

        if result.started_at:
            start = datetime.fromisoformat(result.started_at)
            end = datetime.fromisoformat(result.completed_at)
            result.duration_seconds = round(
                (end - start).total_seconds(),
                3,
            )

    return result
