import datetime

def log_attack(ip, attack_type, payload):

    with open("logs/attacks.log", "a") as file:

        file.write(
            f"[{datetime.datetime.now()}] "
            f"IP: {ip} | "
            f"Attack: {attack_type} | "
            f"Payload: {payload}\n"
        )