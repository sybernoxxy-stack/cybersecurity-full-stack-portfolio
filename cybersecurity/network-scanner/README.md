Python TCP Network Scanner

Project Overview

A Python-based TCP network scanner developed for cybersecurity learning and authorized security testing.

The tool checks selected TCP ports on a specified IPv4 address and reports whether each port is open, closed, or filtered.

Features

- Scans selected TCP ports.
- Accepts an IPv4 target address.
- Identifies open and closed/filtered ports.
- Displays a scan summary.
- Generates a text-based scan report.

Technologies Used

- Python 3
- Socket Programming
- TCP/IP Networking

Testing

The scanner was tested against the local loopback address "127.0.0.1".

Security and Ethical Use

This project is intended for educational purposes and authorized testing only. Always obtain permission before scanning systems or networks you do not own or administer.

Project Status

Completed initial working version.


Advanced Network Scanner V2.0

An improved TCP network scanner built with Python.

Additional Features

- Custom TCP port selection.
- Concurrent scanning using ThreadPoolExecutor.
- Open, closed, and filtered port classification.
- Scan duration measurement.
- Automatic text report generation.

Test Results

Tested against the local loopback address "127.0.0.1" using five TCP ports.

- Ports tested: 5
- Open ports: 0
- Closed ports: 5
- Filtered ports: 0

Generated Report

"advanced_network_scan_report.txt"
