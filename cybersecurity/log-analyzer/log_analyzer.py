
import re
from collections import Counter
from datetime import datetime

# Sample security logs for learning and testing
SAMPLE_LOGS = [
    "Failed password for admin from 192.168.1.10 port 4500 ssh2",
    "Accepted password for user from 192.168.1.20 port 4501 ssh2",
    "Failed password for root from 192.168.1.10 port 4502 ssh2",
    "Invalid user guest from 192.168.1.30 port 4503",
    "Failed password for admin from 192.168.1.10 port 4504 ssh2",
    "Accepted password for user from 192.168.1.20 port 4505 ssh2",
    "Failed password for test from 192.168.1.40 port 4506 ssh2",
    "Failed password for root from 192.168.1.10 port 4507 ssh2"
]


def analyze_logs(log_lines):
    failed = 0
    successful = 0
    invalid_users = 0
    failed_ips = Counter()

    for line in log_lines:
        ip_match = re.search(
            r"from (\d{1,3}(?:\.\d{1,3}){3})",
            line
        )

        ip = ip_match.group(1) if ip_match else "Unknown"

        if "Failed password" in line:
            failed += 1
            failed_ips[ip] += 1

        elif "Accepted password" in line:
            successful += 1

        elif "Invalid user" in line:
            invalid_users += 1

    return failed, successful, invalid_users, failed_ips


def main():
    print("=" * 48)
    print("       PYTHON SECURITY LOG ANALYZER")
    print("=" * 48)

    print("\n1. Analyze built-in sample logs")
    print("2. Analyze a local log file")

    choice = input("\nSelect option (1 or 2): ").strip()

    if choice == "1":
        logs = SAMPLE_LOGS

    elif choice == "2":
        filename = input("Enter log file path: ").strip()

        try:
            with open(filename, "r", encoding="utf-8") as file:
                logs = file.readlines()
        except (OSError, UnicodeError) as error:
            print("Could not read file:", error)
            return

    else:
        print("Invalid selection.")
        return

    failed, successful, invalid, failed_ips = analyze_logs(logs)

    print("\n" + "=" * 48)
    print("             SECURITY REPORT")
    print("=" * 48)

    print("Total log entries:", len(logs))
    print("Failed logins:", failed)
    print("Successful logins:", successful)
    print("Invalid user events:", invalid)

    print("\nFailed login activity by IP:")

    if failed_ips:
        for ip, count in failed_ips.most_common():
            print(f"{ip}: {count} failed attempts")
    else:
        print("No failed login events found.")

    print("\nPotentially suspicious activity:")

    suspicious = False

    for ip, count in failed_ips.items():
        if count >= 3:
            print(f"WARNING: {ip} has {count} failed attempts.")
            suspicious = True

    if not suspicious:
        print("No IP reached the demonstration threshold.")

    report_name = "security_log_report.txt"

    with open(report_name, "w", encoding="utf-8") as report:
        report.write("PYTHON SECURITY LOG ANALYSIS REPORT\n")
        report.write(f"Generated: {datetime.now()}\n")
        report.write(f"Total entries: {len(logs)}\n")
        report.write(f"Failed logins: {failed}\n")
        report.write(f"Successful logins: {successful}\n")
        report.write(f"Invalid user events: {invalid}\n")
        report.write("\nFailed attempts by IP:\n")

        for ip, count in failed_ips.most_common():
            report.write(f"{ip}: {count}\n")

    print("\nReport saved as:", report_name)
    print("Analysis complete!")


if __name__ == "__main__":
    main()
