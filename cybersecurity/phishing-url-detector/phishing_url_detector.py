
import ipaddress
import datetime
from urllib.parse import urlparse

SUSPICIOUS_KEYWORDS = [
    "login", "verify", "account", "update",
    "secure", "password", "banking", "confirm",
    "signin", "wallet", "free", "urgent"
]

URL_SHORTENERS = [
    "bit.ly", "tinyurl.com", "t.co",
    "is.gd", "cutt.ly", "shorturl.at"
]


def analyze_url(url):
    findings = []
    risk_score = 0

    try:
        parsed = urlparse(url)
        hostname = parsed.hostname
    except ValueError:
        return None, None

    if not hostname or parsed.scheme not in ("http", "https"):
        return None, None

    print("\nANALYSING URL...")
    print("Target:", url)

    # Check HTTPS usage
    if parsed.scheme != "https":
        findings.append("URL does not use HTTPS.")
        risk_score += 1
    else:
        findings.append(
            "HTTPS is enabled (this does not guarantee safety)."
        )

    # Check whether hostname is an IP address
    is_ip = False

    try:
        ipaddress.ip_address(hostname)
        is_ip = True
        findings.append(
            "IP address used instead of a domain name."
        )
        risk_score += 2
    except ValueError:
        pass

    # Check for embedded login credentials
    if parsed.username or parsed.password:
        findings.append(
            "URL contains embedded login credentials."
        )
        risk_score += 2

    # Check suspicious keywords
    combined_text = (
        hostname + " " + parsed.path
    ).lower()

    matched_keywords = [
        word for word in SUSPICIOUS_KEYWORDS
        if word in combined_text
    ]

    if matched_keywords:
        findings.append(
            "Suspicious keywords: "
            + ", ".join(matched_keywords)
        )
        risk_score += min(len(matched_keywords), 3)

    # Check known URL shorteners
    if hostname.lower() in URL_SHORTENERS:
        findings.append(
            "Known URL shortening service detected."
        )
        risk_score += 2

    # Check excessive subdomains
    if not is_ip and len(hostname.split(".")) > 3:
        findings.append(
            "Unusually many domain sections detected."
        )
        risk_score += 1

    # Check punycode
    if "xn--" in hostname.lower():
        findings.append("Punycode domain detected.")
        risk_score += 2

    # Check URL length
    if len(url) > 100:
        findings.append("Unusually long URL.")
        risk_score += 1

    if not findings:
        findings.append(
            "No suspicious patterns detected by these rules."
        )

    # Determine risk level
    if risk_score >= 5:
        risk_level = "HIGH"
    elif risk_score >= 2:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    return findings, risk_level


def main():
    print("=" * 45)
    print("       PHISHING URL DETECTOR")
    print("=" * 45)

    url = input("\nEnter URL to analyse: ").strip()

    findings, risk_level = analyze_url(url)

    if findings is None:
        print("\nInvalid URL.")
        print("Enter a valid HTTP or HTTPS URL.")
        return

    print("\nSECURITY ANALYSIS RESULTS")
    print("-" * 35)

    for finding in findings:
        print("-", finding)

    print("\nRisk level:", risk_level)

    report = [
        "PHISHING URL DETECTOR REPORT",
        "=" * 40,
        f"Date: {datetime.datetime.now()}",
        f"URL: {url}",
        f"Risk level: {risk_level}",
        "",
        "FINDINGS",
        *[f"- {item}" for item in findings],
        "",
        "DISCLAIMER: This is a basic rule-based detector.",
        "It cannot confirm whether a website is malicious or safe."
    ]

    with open("phishing_url_report.txt", "w") as file:
        file.write("\n".join(report))

    print("\nReport saved as phishing_url_report.txt")


if __name__ == "__main__":
    main()
