
import socket
from datetime import datetime
from pathlib import Path
import ipaddress

REPORT_FILE = Path(__file__).resolve().parent / "port_security_report.txt"

PORTS = {
    21: ("FTP", "High"),
    22: ("SSH", "Medium"),
    23: ("Telnet", "High"),
    25: ("SMTP", "Medium"),
    53: ("DNS", "Low"),
    80: ("HTTP", "Medium"),
    110: ("POP3", "Medium"),
    139: ("NetBIOS", "High"),
    143: ("IMAP", "Medium"),
    443: ("HTTPS", "Low"),
    445: ("SMB", "High"),
    3306: ("MySQL", "High"),
    3389: ("Remote Desktop", "High"),
    5432: ("PostgreSQL", "High"),
    8080: ("HTTP Alternate", "Medium")
}


def scan_port(target, port):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(1)

    try:
        result = sock.connect_ex((target, port))

        if result == 0:
            return "OPEN"
        return "CLOSED"

    except socket.timeout:
        return "FILTERED"

    except OSError:
        return "UNREACHABLE"

    finally:
        sock.close()


def run_scan():
    target = input("\nEnter authorized target IP (use 127.0.0.1 for this test): ")

    try:
        ipaddress.ip_address(target)
    except ValueError:
        print("Invalid IP address.")
        return

    if target != "127.0.0.1":
        confirm = input(
            "Confirm you own or have permission to scan this IP (yes/no): "
        ).lower()

        if confirm != "yes":
            print("Scan cancelled.")
            return

    print("\nStarting port security assessment...")
    print("Target:", target)

    results = []
    open_count = 0

    for port, details in PORTS.items():
        service, risk = details
        status = scan_port(target, port)

        if status == "OPEN":
            open_count += 1

        results.append((port, service, status, risk))

        print(
            f"Port {port:<5} | {service:<15} | "
            f"{status:<10} | Risk: {risk}"
        )

    report = [
        "PYTHON PORT SECURITY ASSESSMENT",
        "================================",
        f"Date: {datetime.now()}",
        f"Target: {target}",
        f"Ports checked: {len(PORTS)}",
        f"Open ports: {open_count}",
        "",
        "SCAN RESULTS:"
    ]

    for port, service, status, risk in results:
        report.append(
            f"Port {port} | {service} | {status} | Risk: {risk}"
        )

    report.extend([
        "",
        "SECURITY NOTES:",
        "Open ports may expose network services.",
        "Risk labels are general guidance, not proof of vulnerability.",
        "Investigate unexpected open services and restrict access where appropriate."
    ])

    REPORT_FILE.write_text("\n".join(report), encoding="utf-8")

    print("\n================================")
    print("PORT SECURITY ASSESSMENT COMPLETE")
    print("================================")
    print("Ports checked:", len(PORTS))
    print("Open ports:", open_count)
    print("Report saved as:", REPORT_FILE.name)


def main():
    while True:
        print("\n================================")
        print("   PYTHON PORT SECURITY CHECKER")
        print("================================")
        print("1. Run port security assessment")
        print("2. Exit")

        choice = input("\nSelect option (1-2): ")

        if choice == "1":
            run_scan()
        elif choice == "2":
            print("Exiting Port Security Checker.")
            break
        else:
            print("Invalid option.")


if __name__ == "__main__":
    main()
