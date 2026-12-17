import os
import random
from datetime import datetime, timedelta

def generate_auth_logs(filename="mock_auth.log"):
    # Generate timestamp sequences starting from 1 hour ago
    base_time = datetime.now() - timedelta(hours=1)
    
    # Common auth log components
    host = "sec-prod-srv01"
    
    lines = []
    
    # 1. Normal system activity & sudo
    t = base_time
    lines.append(f"{t.strftime('%b %d %H:%M:%S')} {host} systemd[1]: Started Session 128 of user root.")
    
    t += timedelta(minutes=5)
    lines.append(f"{t.strftime('%b %d %H:%M:%S')} {host} sshd[10412]: Connection from 192.168.1.15 port 58921 on local_ip port 22")
    lines.append(f"{t.strftime('%b %d %H:%M:%S')} {host} sshd[10412]: Accepted password for nur from 192.168.1.15 port 58921 ssh2")
    lines.append(f"{t.strftime('%b %d %H:%M:%S')} {host} sshd[10412]: pam_unix(sshd:session): session opened for user nur by (uid=0)")
    
    t += timedelta(minutes=2)
    lines.append(f"{t.strftime('%b %d %H:%M:%S')} {host} sudo:    nur : TTY=pts/1 ; PWD=/home/nur ; USER=root ; COMMAND=/usr/bin/apt-get update")
    
    # 2. Sudo command acting as root - suspicious but normal
    t += timedelta(minutes=3)
    lines.append(f"{t.strftime('%b %d %H:%M:%S')} {host} sudo:    nur : TTY=pts/1 ; PWD=/home/nur ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow")
    
    # 3. Direct root login attempt from external IP (Critical alert)
    t += timedelta(minutes=4)
    lines.append(f"{t.strftime('%b %d %H:%M:%S')} {host} sshd[11200]: Accepted password for root from 198.51.100.80 port 41234 ssh2")
    lines.append(f"{t.strftime('%b %d %H:%M:%S')} {host} sshd[11200]: pam_unix(sshd:session): session opened for user root by (uid=0)")
    
    # 4. SSH Brute Force Attack: 8 failed attempts in 20 seconds from IP 198.51.100.42
    t += timedelta(minutes=10)
    attacker_ip = "198.51.100.42"
    for i in range(8):
        t += timedelta(seconds=random.randint(1, 3))
        # Mix invalid users and failed passwords
        if i % 3 == 0:
            lines.append(f"{t.strftime('%b %d %H:%M:%S')} {host} sshd[1200{i}]: Invalid user admin from {attacker_ip} port 4912{i}")
        lines.append(f"{t.strftime('%b %d %H:%M:%S')} {host} sshd[1200{i}]: Failed password for invalid user admin from {attacker_ip} port 4912{i} ssh2")
        
    # Attack succeeds (brute force compromise check)
    t += timedelta(seconds=2)
    lines.append(f"{t.strftime('%b %d %H:%M:%S')} {host} sshd[12010]: Accepted password for root from {attacker_ip} port 49130 ssh2")
    lines.append(f"{t.strftime('%b %d %H:%M:%S')} {host} sshd[12010]: pam_unix(sshd:session): session opened for user root by (uid=0)")

    # 5. Normal system logout
    t += timedelta(minutes=15)
    lines.append(f"{t.strftime('%b %d %H:%M:%S')} {host} sshd[10412]: pam_unix(sshd:session): session closed for user nur")
    
    with open(filename, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    print(f"[OK] Generated {len(lines)} mock authentication logs in '{filename}'")

def generate_web_logs(filename="mock_web.log"):
    base_time = datetime.now() - timedelta(hours=1)
    lines = []
    
    # List of normal resources
    pages = ["/index.html", "/products", "/about", "/contact", "/css/style.css", "/js/app.js", "/images/logo.png"]
    user_agents = [
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1 Safari/605.1.15",
        "Mozilla/5.0 (iPhone; CPU iPhone OS 17_1_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1 Mobile/15E148 Safari/604.1"
    ]
    
    t = base_time
    
    # 1. Normal traffic (approx 50 lines)
    for _ in range(50):
        t += timedelta(seconds=random.randint(5, 30))
        ip = f"192.168.1.{random.randint(10, 200)}"
        page = random.choice(pages)
        ua = random.choice(user_agents)
        lines.append(f'{ip} - - [{t.strftime("%d/%b/%Y:%H:%M:%S")} +0300] "GET {page} HTTP/1.1" 200 {random.randint(200, 15000)} "https://company.com/" "{ua}"')

    # 2. SQL Injection Attack from IP 198.51.100.42
    t += timedelta(minutes=2)
    attacker_ip = "198.51.100.42"
    ua = "Mozilla/5.0 (X11; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/119.0"
    sqli_payload = "/items?id=1%20UNION%20SELECT%20null,username,password%20FROM%20users"
    lines.append(f'{attacker_ip} - - [{t.strftime("%d/%b/%Y:%H:%M:%S")} +0300] "GET {sqli_payload} HTTP/1.1" 200 4521 "http://attacker-site.com/" "{ua}"')

    # 3. Path Traversal Attack from IP 203.0.113.88
    t += timedelta(minutes=1)
    traversal_ip = "203.0.113.88"
    traversal_payload = "/view_file.php?file=../../../../etc/passwd"
    lines.append(f'{traversal_ip} - - [{t.strftime("%d/%b/%Y:%H:%M:%S")} +0300] "GET {traversal_payload} HTTP/1.1" 404 152 "-" "{ua}"')

    # 4. Access to Sensitive Directory (Successful: Status 200 / Attempt: Status 403)
    t += timedelta(minutes=1)
    lines.append(f'{traversal_ip} - admin [{t.strftime("%d/%b/%Y:%H:%M:%S")} +0300] "GET /wp-admin HTTP/1.1" 200 4210 "-" "{ua}"')
    
    t += timedelta(seconds=15)
    lines.append(f'{attacker_ip} - - [{t.strftime("%d/%b/%Y:%H:%M:%S")} +0300] "GET /.env HTTP/1.1" 403 50 "-" "{ua}"')

    # 5. XSS Attempt
    t += timedelta(minutes=1)
    xss_payload = "/search?query=%3Cscript%3Ealert(document.cookie)%3C/script%3E"
    lines.append(f'{traversal_ip} - - [{t.strftime("%d/%b/%Y:%H:%M:%S")} +0300] "GET {xss_payload} HTTP/1.1" 400 320 "-" "{ua}"')

    # 6. HTTP Error Spike Scanning (Directory Brute-forcing) from IP 192.0.2.77
    # 12 requests to non-existent directories in 20 seconds, resulting in 404
    t += timedelta(minutes=5)
    scanner_ip = "192.0.2.77"
    scan_paths = ["/admin", "/config.php", "/.git", "/backup.zip", "/config/databases.yml", "/manager", "/wp-login.php", "/administrator", "/db_backup", "/id_rsa", "/shadow", "/private.key"]
    for path in scan_paths:
        t += timedelta(seconds=random.randint(1, 2))
        lines.append(f'{scanner_ip} - - [{t.strftime("%d/%b/%Y:%H:%M:%S")} +0300] "GET {path} HTTP/1.1" 404 185 "-" "gobuster/3.5.0"')

    with open(filename, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    print(f"[OK] Generated {len(lines)} mock web access logs in '{filename}'")

def generate_syslog_logs(filename="mock_syslog.log"):
    base_time = datetime.now() - timedelta(hours=1)
    lines = []
    
    # We will generate a mix of RFC3164 (BSD) and RFC5424 formats
    host = "sec-prod-srv01"
    t = base_time
    
    # 1. BSD RFC3164 line
    t += timedelta(minutes=1)
    lines.append(f"{t.strftime('%b %d %H:%M:%S')} {host} dhclient[921]: DHCPREQUEST on eth0 to 192.168.1.1 port 67")
    lines.append(f"{t.strftime('%b %d %H:%M:%S')} {host} dhclient[921]: DHCPACK from 192.168.1.1")
    
    # 2. RFC5424 formatted line
    t += timedelta(minutes=3)
    ts_iso = t.isoformat() + "Z"
    lines.append(f"<34>1 {ts_iso} {host} systemd 1 - - Started Periodic Command Scheduler.")
    
    # 3. An error in BSD format (which parser will highlight as WARNING because it contains 'unable to')
    t += timedelta(minutes=10)
    lines.append(f"{t.strftime('%b %d %H:%M:%S')} {host} cron[881]: unable to read cron table for user mail: permission denied")
    
    # 4. Critical severity RFC5424 log (PRI=27 => Severity 3 = ERROR)
    t += timedelta(minutes=15)
    ts_iso = t.isoformat() + "Z"
    lines.append(f"<27>1 {ts_iso} {host} postgres[441] DB-881 - Failed to start database cluster: lock file exists.")

    with open(filename, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    print(f"[OK] Generated {len(lines)} mock syslog logs in '{filename}'")

if __name__ == "__main__":
    generate_auth_logs()
    generate_web_logs()
    generate_syslog_logs()
