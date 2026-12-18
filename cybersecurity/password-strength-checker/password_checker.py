
import re
import getpass


def check_password_strength(password):
    score = 0
    suggestions = []

    if len(password) >= 12:
        score += 2
    elif len(password) >= 8:
        score += 1
    else:
        suggestions.append("Use at least 12 characters.")

    if re.search(r"[A-Z]", password):
        score += 1
    else:
        suggestions.append("Add an uppercase letter.")

    if re.search(r"[a-z]", password):
        score += 1
    else:
        suggestions.append("Add a lowercase letter.")

    if re.search(r"\d", password):
        score += 1
    else:
        suggestions.append("Add a number.")

    if re.search(r"[^A-Za-z0-9]", password):
        score += 1
    else:
        suggestions.append("Add a special character.")

    if score >= 6:
        rating = "Strong"
    elif score >= 4:
        rating = "Moderate"
    else:
        rating = "Weak"

    return rating, suggestions


def main():
    print("=== Python Password Strength Checker ===")
    password = getpass.getpass("Enter a test password: ")

    rating, suggestions = check_password_strength(password)

    print(f"\nPassword strength: {rating}")

    if suggestions:
        print("\nRecommendations:")
        for suggestion in suggestions:
            print(f"- {suggestion}")
    else:
        print("Your password meets all the checks!")


if __name__ == "__main__":
    main()
      
