
import socket
from datetime import datetime


def scan_port(target, port):
    """Check whether a TCP port is open."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(1)
            result = sock.connect_ex((target, port))
            return result == 0
    except socket.error:
        return False


def main():
    print("=" * 45)
    print("       PYTHON TCP NETWORK SCANNER")
    print("=" * 45)

    target = input("Enter your authorized test IP: ").strip()

    try:
        socket.inet_aton(target)
    except OSError:
        print("Invalid IPv4 address.")
        return

    ports = [22, 53, 80, 443, 3000, 3306, 8080]

    print("\nTarget:", target)
    print("Started:", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    print("\nScanning selected TCP ports...\n")

    open_ports = []

    for port in ports:
        if scan_port(target, port):
            print(f"[OPEN] TCP port {port}")
            open_ports.append(port)
        else:
            print(f"[CLOSED/FILTERED] TCP port {port}")

    print("\nScan complete.")
    print("Open ports found:", len(open_ports))


if __name__ == "__main__":
    main()
    
