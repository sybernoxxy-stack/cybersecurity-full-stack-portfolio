Python Login Security & Brute-Force Protection Simulator

Project Overview

The Python Login Security Simulator is a cybersecurity educational project that demonstrates basic login authentication and protection against repeated failed login attempts.

The program locks the simulated account after three consecutive failed login attempts.

Project Objectives

- Understand login authentication.
- Demonstrate brute-force protection.
- Track failed login attempts.
- Implement account-lockout functionality.
- Record login security events.
- Practise Python security programming.

Features

- Simulated username and password authentication.
- Password hashing using PBKDF2-HMAC-SHA256.
- Salted password hashing.
- Secure password comparison.
- Failed login attempt tracking.
- Account lockout after three consecutive failures.
- Successful and failed login event logging.
- Automatic security log generation.

Technologies Used

- Python 3
- Hashlib module
- Secrets module
- Datetime module

Demo Credentials

Username: "demo_user"

Password: "SecureDemo123!"

These credentials are for educational testing only.

How to Run

1. Install Python 3.
2. Open the project directory.
3. Run:

python login_security_simulator.py

4. Enter the demo credentials to test successful authentication.
5. Enter incorrect credentials repeatedly to test account lockout.

Test Results

The program was tested successfully.

- First login: Successful.
- Second login: Failed attempt 1.
- Third login: Failed attempt 2.
- Fourth login: Failed attempt 3.
- Security alert: Account locked.
- Security log: Generated successfully.

The account locks after three consecutive failed attempts. A successful login resets the failed-attempt counter.

Security Considerations

- This is an educational login simulator, not a production authentication system.
- The demo credentials are embedded in the source code.
- Production systems should use protected credential storage and additional security controls.
- Account lockout policies should consider denial-of-service risks.
- Security logs should be protected against unauthorized access.

Ethical Use

This project is intended for cybersecurity education and authorized security demonstrations.

Author

Sybernoxxy Technologies Limited

Project Category

Cybersecurity | Python | Authentication | Brute-Force Protection
