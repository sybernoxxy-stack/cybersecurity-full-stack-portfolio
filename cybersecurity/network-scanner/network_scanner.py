import socket
from datetime import datetime

PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    3306: "MySQL",
    5432: "PostgreSQL",
    8080: "HTTP Alternative"
}


def scan_port(target, port):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(1)
            return sock.connect_ex((target, port)) == 0
    except OSError:
        return False


def main():
    print("=" * 45)
    print("       PYTHON NETWORK SCANNER V2.0")
    print("=" * 45)

    target = input("Enter authorized test IPv4 address: ").strip()

    try:
        socket.inet_aton(target)
    except OSError:
        print("Invalid IPv4 address.")
        return

    results = []
    started = datetime.now()

    print("\nTarget:", target)
    print("Started:", started.strftime("%Y-%m-%d %H:%M:%S"))
    print("\nScanning selected TCP ports...\n")

    for port, service in PORTS.items():
        if scan_port(target, port):
            status = "OPEN"
            results.append((port, service, status))
            print(f"[OPEN] {port} - {service}")
        else:
            status = "CLOSED/FILTERED"
            print(f"[CLOSED/FILTERED] {port} - {service}")

    print("\n" + "=" * 45)
    print("SCAN SUMMARY")
    print("=" * 45)
    print("Target:", target)
    print("Ports tested:", len(PORTS))
    print("Open ports:", len(results))

    filename = "network_scan_report.txt"

    with open(filename, "w") as report:
        report.write("PYTHON NETWORK SCANNER V2.0\n")
        report.write(f"Target: {target}\n")
        report.write(f"Date: {started}\n")
        report.write("\nOPEN PORTS:\n")

        if results:
            for port, service, status in results:
                report.write(f"{port} - {service} - {status}\n")
        else:
            report.write("No open ports detected.\n")

    print("\nReport saved as:", filename)
    print("Scan complete!")


if __name__ == "__main__":
    main()
    
