import re

COMMON_PASSWORDS = {
    "password",
    "password123",
    "12345678",
    "123456789",
    "qwerty",
    "qwerty123",
    "admin123",
    "letmein",
    "welcome",
    "iloveyou",
}

LEET_MAP = str.maketrans({
    "@": "a",
    "$": "s",
    "0": "o",
    "1": "i",
    "3": "e",
    "5": "s",
    "7": "t"
})


def normalize_password(password):
    return password.lower().translate(LEET_MAP)


def check_password_strength(password):
    score = 0
    suggestions = []

    normalized = normalize_password(password)

    # Check against common passwords
    if normalized in COMMON_PASSWORDS:
        return "Very Weak", 0, [
            "This password is common or predictable.",
            "Choose a unique password or passphrase."
        ]

    # Check length
    if len(password) >= 15:
        score += 3
    elif len(password) >= 12:
        score += 2
    elif len(password) >= 8:
        score += 1
        suggestions.append("Use at least 12-15 characters.")
    else:
        suggestions.append("Use at least 12-15 characters.")

    # Check uppercase letters
    if re.search(r"[A-Z]", password):
        score += 1
    else:
        suggestions.append("Add an uppercase letter.")

    # Check lowercase letters
    if re.search(r"[a-z]", password):
        score += 1
    else:
        suggestions.append("Add a lowercase letter.")

    # Check numbers
    if re.search(r"\d", password):
        score += 1
    else:
        suggestions.append("Add a number.")

    # Check special characters
    if re.search(r"[^A-Za-z0-9]", password):
        score += 1
    else:
        suggestions.append("Add a special character.")

    # Determine strength
    if score >= 6 and len(password) >= 12:
        rating = "Strong"
    elif score >= 4 and len(password) >= 8:
        rating = "Moderate"
    else:
        rating = "Weak"

    return rating, score, suggestions


def main():
    print("=" * 42)
    print(" PYTHON PASSWORD STRENGTH CHECKER V2.0")
    print("=" * 42)

    password = input("\nEnter a fictional test password: ")

    rating, score, suggestions = check_password_strength(password)

    print("\nPassword Strength:", rating)
    print("Security Score:", score, "/ 7")

    if suggestions:
        print("\nRecommendations:")
        for item in suggestions:
            print("-", item)
    else:
        print("\nAll basic checks passed!")

    print("\nNote: This is an educational checker,")
    print("not a complete password security audit.")


if __name__ == "__main__":
    main()
