
import hashlib
import secrets
import datetime

MAX_ATTEMPTS = 3

# Simulated demo account credentials
DEMO_USERNAME = "demo_user"
DEMO_PASSWORD = "SecureDemo123!"

# Generate a salted password hash for the demo account
SALT = secrets.token_bytes(16)

PASSWORD_HASH = hashlib.pbkdf2_hmac(
    "sha256",
    DEMO_PASSWORD.encode(),
    SALT,
    200000
)

failed_attempts = 0
account_locked = False


def verify_password(password):
    entered_hash = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode(),
        SALT,
        200000
    )

    return secrets.compare_digest(
        entered_hash,
        PASSWORD_HASH
    )


def record_event(message):
    timestamp = datetime.datetime.now()

    with open("login_security_log.txt", "a") as file:
        file.write(f"{timestamp} - {message}\n")


def login():
    global failed_attempts, account_locked

    print("\n========== LOGIN SYSTEM ==========")

    if account_locked:
        print("ACCOUNT LOCKED!")
        print("Too many failed login attempts.")
        return

    username = input("Enter username: ")
    password = input("Enter password: ")

    if username == DEMO_USERNAME and verify_password(password):
        print("\nLOGIN SUCCESSFUL!")
        print("Welcome,", username)

        failed_attempts = 0
        record_event(f"Successful login: {username}")

    else:
        failed_attempts += 1

        print("\nLOGIN FAILED!")
        print("Invalid username or password.")
        print("Failed attempts:", failed_attempts)

        record_event(
            f"Failed login attempt for username: {username}"
        )

        remaining = MAX_ATTEMPTS - failed_attempts

        if failed_attempts >= MAX_ATTEMPTS:
            account_locked = True
            print("\nSECURITY ALERT: ACCOUNT LOCKED!")
            record_event("Account locked after repeated failures.")
        else:
            print("Attempts remaining:", remaining)


def main():
    print("=" * 40)
    print(" LOGIN SECURITY SIMULATOR")
    print("=" * 40)

    print("\nDemo username:", DEMO_USERNAME)
    print("Use the demo password supplied for testing.")

    while not account_locked:
        login()

        if account_locked:
            break

        choice = input("\nTry another login? (y/n): ").lower()

        if choice != "y":
            break

    print("\nLogin simulation finished.")
    print("Security events saved in login_security_log.txt")


if __name__ == "__main__":
    main()
