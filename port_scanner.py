"""
scanner/port_scanner.py
-----------------------
Scans common TCP ports. Each finding now includes a 'remediation' field.
"""

import socket
from urllib.parse import urlparse

# (port, service_name, risk_level, description, remediation)
PORTS_TO_SCAN = [
    (21,   "FTP",        "High",
     "FTP transfers data in plaintext. Credentials and data can be intercepted.",
     "1. Disable FTP entirely if not needed: sudo systemctl disable vsftpd. "
     "2. Replace FTP with SFTP (SSH File Transfer Protocol) or FTPS (FTP over TLS). "
     "3. If FTP is required, restrict it to specific IP addresses via firewall rules. "
     "4. Use a firewall (iptables/UFW) to block port 21 from the public internet."),

    (22,   "SSH",        "Medium",
     "Exposed SSH increases brute-force attack surface.",
     "1. Move SSH to a non-standard port (e.g. 2222) to reduce automated attacks. "
     "2. Disable password authentication; use SSH key pairs only. "
     "3. Use fail2ban to automatically block repeated failed login attempts. "
     "4. Restrict SSH access to specific IP addresses using firewall rules. "
     "5. Keep OpenSSH updated to the latest version."),

    (23,   "Telnet",     "High",
     "Telnet is unencrypted and obsolete. Any open Telnet port is a critical risk.",
     "1. Disable Telnet immediately: sudo systemctl disable telnet. "
     "2. Remove the telnet server package: sudo apt remove telnetd. "
     "3. Replace with SSH for all remote management. "
     "4. Block port 23 on your firewall: ufw deny 23."),

    (25,   "SMTP",       "Medium",
     "Open SMTP may allow spam relay or expose mail infrastructure.",
     "1. Configure SMTP authentication to prevent open relay. "
     "2. Restrict port 25 access to trusted mail servers only. "
     "3. Enable TLS encryption for all SMTP connections. "
     "4. Use SPF, DKIM, and DMARC records to prevent email spoofing."),

    (80,   "HTTP",       "Low",
     "HTTP is expected for web servers. Ensure sensitive data is served over HTTPS.",
     "Redirect all HTTP traffic to HTTPS using a 301 redirect. "
     "Apache: Redirect permanent / https://yourdomain.com/. "
     "Nginx: return 301 https://$host$request_uri;"),

    (443,  "HTTPS",      "Low",
     "HTTPS is expected and correct.",
     "Verify your SSL certificate is valid and up to date. "
     "Test your SSL configuration at ssllabs.com/ssltest/. "
     "Enable HTTP/2 for better performance. Implement HSTS."),

    (3306, "MySQL",      "High",
     "Exposed MySQL port allows direct database access attempts.",
     "1. Bind MySQL to localhost only: in my.cnf set bind-address = 127.0.0.1. "
     "2. Block port 3306 in your firewall: ufw deny 3306. "
     "3. Use SSH tunnelling for remote database access instead. "
     "4. Never create MySQL users with '%' host — use 'localhost' or specific IPs. "
     "5. Regularly audit MySQL user accounts and remove unused ones."),

    (5432, "PostgreSQL", "High",
     "Exposed PostgreSQL port. Databases should never be publicly accessible.",
     "1. Bind PostgreSQL to localhost: in postgresql.conf set listen_addresses = 'localhost'. "
     "2. Block port 5432 in your firewall. "
     "3. Use pg_hba.conf to restrict which hosts can connect. "
     "4. Use SSH tunnelling for remote database administration."),

    (6379, "Redis",      "High",
     "Redis is often unauthenticated by default. An exposed port can lead to full server compromise.",
     "1. Bind Redis to localhost: in redis.conf set bind 127.0.0.1. "
     "2. Enable authentication: set requirepass YourStrongPassword in redis.conf. "
     "3. Block port 6379 on your firewall immediately. "
     "4. Disable the CONFIG command in production: rename-command CONFIG ''. "
     "5. Run Redis as a non-root user with minimal OS permissions."),

    (8080, "HTTP-Alt",   "Medium",
     "Alternative HTTP port. May expose development servers or admin panels.",
     "1. Check what application is listening on port 8080 (netstat -tlnp | grep 8080). "
     "2. If it's a development server, stop it in production: it should not be publicly accessible. "
     "3. If it's an admin panel, protect it with IP allowlisting and strong authentication. "
     "4. Use a reverse proxy (Nginx) to route traffic through port 443 instead."),

    (8443, "HTTPS-Alt",  "Low",
     "Alternative HTTPS port. Verify what service is running here.",
     "Check what service is listening on port 8443. Ensure it uses a valid TLS certificate "
     "and is protected with proper authentication if it's an admin panel."),

    (27017, "MongoDB",   "High",
     "Exposed MongoDB port. Historically a source of mass data breaches due to no-auth defaults.",
     "1. Enable authentication in mongod.conf: security: authorization: enabled. "
     "2. Bind to localhost: net: bindIp: 127.0.0.1. "
     "3. Block port 27017 in your firewall immediately. "
     "4. Create role-based user accounts with least privilege. "
     "5. Enable TLS/SSL for MongoDB connections."),
]

TIMEOUT = 1.0


def _get_host(url: str) -> str:
    parsed = urlparse(url)
    return parsed.hostname or url


def scan_ports(url: str) -> list:
    findings = []
    host = _get_host(url)
    open_ports = []

    for port, service, risk, description, remediation in PORTS_TO_SCAN:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(TIMEOUT)
            result = sock.connect_ex((host, port))
            sock.close()
            if result == 0:
                open_ports.append((port, service, risk, description, remediation))
        except socket.gaierror:
            findings.append({
                "category": "Port Scanner",
                "description": f"Could not resolve hostname: {host}",
                "risk": "Low",
                "details": "DNS resolution failed during port scanning.",
                "remediation": "Verify the domain name is correct and DNS is working.",
            })
            return findings
        except Exception:
            pass

    for port, service, risk, description, remediation in open_ports:
        findings.append({
            "category": "Open Port",
            "description": f"Port {port} ({service}) is open.",
            "risk": risk,
            "details": description,
            "remediation": remediation,
        })

    if not open_ports:
        findings.append({
            "category": "Port Scan",
            "description": "No common high-risk ports found open.",
            "risk": "Low",
            "details": f"Checked {len(PORTS_TO_SCAN)} ports on {host}. All appear closed or filtered.",
            "remediation": "Good posture! Continue to regularly audit open ports using tools like nmap.",
        })

    return findings
