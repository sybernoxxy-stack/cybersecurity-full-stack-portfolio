Python Port Security Checker

Overview

A Python-based cybersecurity tool that checks selected TCP ports on an authorized target and identifies potentially exposed network services.

Features

- Checks 15 common TCP ports.
- Identifies open and closed ports.
- Detects filtered or unreachable ports.
- Identifies common network services.
- Assigns general security risk classifications.
- Generates a port security assessment report.

Technologies Used

- Python 3
- Socket Programming
- IP Address Validation
- File Handling

Ports and Services

The scanner checks common services, including:

- FTP
- SSH
- Telnet
- SMTP
- DNS
- HTTP
- HTTPS
- SMB
- MySQL
- Remote Desktop

How to Run

1. Open "port_security_checker.py" in a Python environment.
2. Run the program.
3. Select option "1".
4. Enter "127.0.0.1" for the local test.
5. Review the scan results.

Sample Test Results

- Target: 127.0.0.1
- Ports checked: 15
- Open ports: 0
- Closed ports: 15

Output

The program generates "port_security_report.txt".

Security Notice

Only scan devices and networks you own or have explicit permission to assess. An open port does not automatically mean a vulnerability exists.

Project Purpose

This project demonstrates basic TCP port assessment, network socket programming, service identification, and security risk awareness.
