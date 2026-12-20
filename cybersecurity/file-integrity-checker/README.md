Python File Integrity Checker

Overview

A Python cybersecurity tool that uses SHA-256 cryptographic hashing to monitor file integrity and detect unauthorized modifications.

Features

- Calculates SHA-256 file hashes.
- Saves original file hashes as a baseline.
- Verifies file integrity.
- Detects modified files.
- Generates integrity verification reports.
- Identifies missing files.

Technologies Used

- Python 3
- SHA-256
- hashlib
- JSON
- File Handling

How to Run

1. Open "file_integrity_checker.py".
2. Run the program.
3. Select option 1 to create the sample file.
4. Select option 2 to save the original hash.
5. Select option 3 to verify file integrity.

Security Testing

Test 1: Unmodified File

The checker successfully verified that the current SHA-256 hash matched the original hash.

Result: UNCHANGED - File integrity verified.

Test 2: Modified File

An unauthorized modification was introduced into the sample file.

The checker detected the hash mismatch.

Result: WARNING - File has been modified.

Output

The program generates an integrity report named "integrity_report.txt".

Project Purpose

This project demonstrates practical knowledge of cryptographic hashing, file integrity monitoring, and detection of unauthorized file modifications.
