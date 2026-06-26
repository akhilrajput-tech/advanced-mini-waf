import re

patterns = {

    "SQL Injection": [
        r"(?i)(union select)",
        r"(?i)(or 1=1)",
        r"(?i)(drop table)",
        r"(--)"
    ],

    "XSS Attack": [
        r"(?i)(<script>)",
        r"(?i)(javascript:)"
    ],

    "Command Injection": [
        r"(;|\|\||&&)",
        r"(?i)(whoami)",
        r"(?i)(cat /etc/passwd)"
    ],

    "Path Traversal": [
        r"(\.\./)",
        r"(/etc/passwd)"
    ]
}

def detect_attack(data):

    for attack_type, attack_patterns in patterns.items():

        for pattern in attack_patterns:

            if re.search(pattern, data):
                return attack_type

    return None