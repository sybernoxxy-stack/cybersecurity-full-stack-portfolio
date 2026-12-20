
import hashlib
import json
from pathlib import Path
from datetime import datetime

BASE_DIR = Path(__file__).resolve().parent
SAMPLE_FILE = BASE_DIR / "sample_important_file.txt"
BASELINE_FILE = BASE_DIR / "file_integrity_baseline.json"
REPORT_FILE = BASE_DIR / "integrity_report.txt"


def calculate_hash(file_path):
    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file:
        for chunk in iter(lambda: file.read(4096), b""):
            sha256.update(chunk)

    return sha256.hexdigest()


def create_sample_file():
    SAMPLE_FILE.write_text(
        "This is an important file.\n"
        "File integrity checker security test.\n",
        encoding="utf-8"
    )
    print("\nSample file created successfully.")


def save_baseline():
    if not SAMPLE_FILE.exists():
        print("\nSample file not found. Create it first.")
        return

    file_hash = calculate_hash(SAMPLE_FILE)

    baseline = {
        "file_name": SAMPLE_FILE.name,
        "sha256": file_hash,
        "created_at": datetime.now().isoformat()
    }

    with open(BASELINE_FILE, "w", encoding="utf-8") as file:
        json.dump(baseline, file, indent=4)

    print("\nOriginal SHA-256 hash saved successfully.")
    print("Hash:", file_hash)


def verify_integrity():
    if not BASELINE_FILE.exists():
        print("\nNo baseline found. Save a baseline first.")
        return

    if not SAMPLE_FILE.exists():
        print("\nWARNING: The sample file is missing!")
        status = "FILE MISSING"
        current_hash = "Unavailable"
        original_hash = "Unavailable"
    else:
        with open(BASELINE_FILE, "r", encoding="utf-8") as file:
            baseline = json.load(file)

        original_hash = baseline["sha256"]
        current_hash = calculate_hash(SAMPLE_FILE)

        if current_hash == original_hash:
            status = "UNCHANGED - File integrity verified"
        else:
            status = "WARNING - File has been modified"

    report = (
        "FILE INTEGRITY CHECK REPORT\n"
        "===========================\n"
        f"Date: {datetime.now()}\n"
        f"File: {SAMPLE_FILE.name}\n"
        f"Original SHA-256: {original_hash}\n"
        f"Current SHA-256: {current_hash}\n"
        f"Status: {status}\n"
    )

    print("\n" + report)

    REPORT_FILE.write_text(report, encoding="utf-8")
    print("Report saved as:", REPORT_FILE.name)


def main():
    while True:
        print("\n================================")
        print("   PYTHON FILE INTEGRITY CHECKER")
        print("================================")
        print("1. Create sample file")
        print("2. Save original file hash")
        print("3. Verify file integrity")
        print("4. Exit")

        choice = input("\nSelect option (1-4): ")

        if choice == "1":
            create_sample_file()
        elif choice == "2":
            save_baseline()
        elif choice == "3":
            verify_integrity()
        elif choice == "4":
            print("\nExiting File Integrity Checker.")
            break
        else:
            print("\nInvalid option. Please select 1-4.")


if __name__ == "__main__":
    main()
