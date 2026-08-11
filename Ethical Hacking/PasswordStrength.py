import re
def Password_Strength(password):
    if len(password) < 8:
        return "Too short"
    if not re.search(r"[A-Z]",password):
        return "Missing Upper Case"
    if not re.search(r"[a-z]",password):
        return "Missing Lower Case"
    if not re.search(r"[0-9]",password):
        return "Missing Number"
    if not re.search(r"[!@#\$%\^&\*]",password):
        return "Missing Special character"
    return "Password is strong"

