Python Phishing URL Detector

Project Overview

The Python Phishing URL Detector is a basic cybersecurity tool that analyses website URLs and identifies suspicious characteristics commonly associated with phishing attempts.

It uses predefined rules to flag potentially risky URL patterns.

Project Objectives

- Understand common phishing URL indicators.
- Analyse URL structures.
- Identify suspicious URL patterns.
- Practise Python cybersecurity programming.
- Generate security analysis reports.

Features

- URL format validation.
- HTTPS usage checking.
- IP address detection.
- Suspicious keyword detection.
- URL shortener detection.
- Excessive subdomain detection.
- Punycode detection.
- Unusually long URL detection.
- Risk classification: LOW, MEDIUM, and HIGH.
- Automatic text report generation.

Technologies Used

- Python 3
- "ipaddress" module
- "datetime" module
- "urllib.parse" module

How to Run

1. Install Python 3.
2. Open the project directory.
3. Run:

python phishing_url_detector.py

4. Enter a URL beginning with HTTP or HTTPS.
5. Review the security findings and risk classification.

Test Results

The program was tested using:

"http://192.0.2.10/login/verify-account"

Results:

- HTTPS warning detected.
- IP address detected instead of a domain name.
- Suspicious keywords detected: login, verify, account.
- False excessive-domain-sections warning: resolved.
- Risk level: HIGH.
- Report generated successfully.

Limitations

- This is a basic rule-based detector.
- It does not access websites or verify their reputation.
- It does not use threat-intelligence databases.
- HTTPS does not guarantee that a website is legitimate.
- A high-risk result is a warning, not proof of phishing.
- A low-risk result does not guarantee that a URL is safe.

Ethical Use

Use this tool for cybersecurity education and legitimate security analysis.

Do not use suspicious links to access unknown websites during testing.

Author

Sybernoxxy Technologies Limited

Project Category

Cybersecurity | Python | Phishing Detection | URL Security
