
import socket
import ipaddress
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

print("=" * 55)
print("       ADVANCED PYTHON NETWORK SCANNER V2.0")
print("=" * 55)

# Enter an authorized IPv4 target
target = input("Enter authorized test IPv4 address: ").strip()

try:
    ipaddress.IPv4Address(target)
except ipaddress.AddressValueError:
    print("Error: Please enter a valid IPv4 address.")
    raise SystemExit

# Enter custom ports
port_input = input(
    "Enter ports separated by commas (e.g. 22,80,443): "
)

try:
    ports = sorted(set(int(p.strip()) for p in port_input.split(",")))
    if not ports or any(p < 1 or p > 65535 for p in ports):
        raise ValueError
except ValueError:
    print("Error: Enter valid port numbers from 1 to 65535.")
    raise SystemExit

def scan_port(port):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(0.7)
            result = sock.connect_ex((target, port))

            if result == 0:
                return port, "OPEN"
            elif result == 111 or result == 61 or result == 10061:
                return port, "CLOSED"
            else:
                return port, "FILTERED"

    except socket.timeout:
        return port, "FILTERED"
    except OSError:
        return port, "FILTERED"

print("\nTarget:", target)
print("Ports to test:", len(ports))
print("Started:", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
print("\nScanning...")

start_time = time.time()
results = []

with ThreadPoolExecutor(max_workers=20) as executor:
    tasks = [executor.submit(scan_port, port) for port in ports]

    for task in as_completed(tasks):
        results.append(task.result())

results.sort()

duration = time.time() - start_time

print("\nSCAN RESULTS")
print("=" * 40)

for port, status in results:
    print(f"Port {port}: {status}")

open_ports = [p for p, status in results if status == "OPEN"]
closed_ports = [p for p, status in results if status == "CLOSED"]
filtered_ports = [p for p, status in results if status == "FILTERED"]

print("\nSCAN SUMMARY")
print("=" * 40)
print("Target:", target)
print("Ports tested:", len(ports))
print("Open ports:", len(open_ports))
print("Closed ports:", len(closed_ports))
print("Filtered ports:", len(filtered_ports))
print(f"Duration: {duration:.2f} seconds")

report = [
    "ADVANCED PYTHON NETWORK SCANNER REPORT",
    f"Target: {target}",
    f"Date: {datetime.now()}",
    f"Ports tested: {len(ports)}",
    ""
]

for port, status in results:
    report.append(f"Port {port}: {status}")

report.extend([
    "",
    f"Open ports: {len(open_ports)}",
    f"Closed ports: {len(closed_ports)}",
    f"Filtered ports: {len(filtered_ports)}",
    f"Duration: {duration:.2f} seconds"
])

filename = "advanced_network_scan_report.txt"

with open(filename, "w") as file:
    file.write("\n".join(report))

print("\nReport saved as:", filename)
print("\nScan complete!")
print("Use only on systems you own or have permission to test.")
