import random
from datetime import datetime, timedelta

# Start timestamp
start = datetime(2025, 6, 10, 9, 0, 0)
current = start

# --- ATTACKER IPs (LIMITED & FIXED) ---
ATTACKER_IPS = [
    "185.143.223.15",
    "91.210.107.44",
    "176.32.103.12",
]

# --- USERS ---
invalid_users = [
    "admin", "oracle", "mysql", "ftp",
    "guest", "test", "postgres", "ubuntu",
    "dev", "backup", "nagios"
]

valid_users = [
    "naman", "devuser", "analyst",
    "backup", "sysadmin", "monitor"
]

# --- WEB ENDPOINTS ---
endpoints = [
    "/login",
    "/admin",
    "/dashboard",
    "/api/auth",
    "/wp-admin",
    "/config",
    "/server-status"
]

# --- HELPER FUNCTIONS ---

def random_public_ip():
    """Generate realistic random public IP"""
    return f"{random.randint(11,223)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}"

def random_private_ip():
    """Generate internal IP"""
    return f"192.168.1.{random.randint(2,200)}"

def random_port():
    return random.randint(40000,65000)

logs = []

TOTAL_LINES = 2000

for i in range(TOTAL_LINES):

    current += timedelta(seconds=random.randint(1,3))
    ts = current.strftime("%b %d %H:%M:%S")

    event = random.choices(
        [
            "normal_login",
            "brute_force",
            "user_scan",
            "web_attack",
            "sudo_event",
            "normal_web"
        ],
        weights=[30, 20, 10, 15, 10, 15]
    )[0]

    # -----------------------------
    # NORMAL SSH LOGIN
    # -----------------------------
    if event == "normal_login":

        ip = random_public_ip()
        user = random.choice(valid_users)

        logs.append(
            f"{ts} server sshd[{random.randint(2000,6000)}]: Accepted password for {user} from {ip} port {random_port()} ssh2"
        )

    # -----------------------------
    # BRUTE FORCE ATTACK
    # -----------------------------
    elif event == "brute_force":

        ip = random.choice(ATTACKER_IPS)
        user = random.choice(invalid_users)

        logs.append(
            f"{ts} server sshd[{random.randint(2000,6000)}]: Failed password for invalid user {user} from {ip} port {random_port()} ssh2"
        )

    # -----------------------------
    # USER ENUMERATION SCAN
    # -----------------------------
    elif event == "user_scan":

        ip = random.choice(ATTACKER_IPS)
        user = random.choice(invalid_users)

        logs.append(
            f"{ts} server sshd[{random.randint(2000,6000)}]: Failed password for {user} from {ip} port {random_port()} ssh2"
        )

    # -----------------------------
    # WEB ATTACK
    # -----------------------------
    elif event == "web_attack":

        ip = random.choice(ATTACKER_IPS)
        endpoint = random.choice(endpoints)

        logs.append(
            f'{ts} server nginx: {ip} - - [10/Jun/2025:{current.strftime("%H:%M:%S")} +0000] "POST {endpoint} HTTP/1.1" {random.choice([401,403])}'
        )

    # -----------------------------
    # NORMAL WEB TRAFFIC
    # -----------------------------
    elif event == "normal_web":

        ip = random_public_ip()
        endpoint = random.choice(endpoints)

        logs.append(
            f'{ts} server nginx: {ip} - - [10/Jun/2025:{current.strftime("%H:%M:%S")} +0000] "GET {endpoint} HTTP/1.1" 200'
        )

    # -----------------------------
    # SUDO ACTIVITY
    # -----------------------------
    elif event == "sudo_event":

        ip = random_private_ip()
        user = random.choice(valid_users)

        logs.append(
            f"{ts} server sudo: {user} : TTY=pts/0 ; PWD=/home/{user} ; USER=root ; COMMAND=/usr/bin/systemctl restart nginx"
        )


# Write file
with open("auth.log", "w") as f:
    for line in logs:
        f.write(line + "\n")

print("Generated dataset with", TOTAL_LINES, "log lines")
print("Attacker IPs used:", ATTACKER_IPS)