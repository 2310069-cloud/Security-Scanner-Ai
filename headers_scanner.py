"""
scanner/headers_scanner.py
--------------------------
Checks HTTP response headers for missing or weak security headers.
Each finding now includes a 'remediation' field with actionable fix instructions.
"""

import requests

# (header_name, risk_if_missing, description, remediation)
SECURITY_HEADERS = [
    (
        "Content-Security-Policy",
        "High",
        "Prevents XSS and data injection attacks by controlling which resources the browser can load.",
        "Add a Content-Security-Policy header to your web server or application. "
        "A safe starter policy: Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:. "
        "For Apache add it in .htaccess: Header set Content-Security-Policy \"default-src 'self'\". "
        "For Nginx add to server block: add_header Content-Security-Policy \"default-src 'self'\";"
    ),
    (
        "Strict-Transport-Security",
        "High",
        "Forces HTTPS connections, preventing man-in-the-middle attacks.",
        "Add the HSTS header with a long max-age. Example: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload. "
        "Apache: Header always set Strict-Transport-Security \"max-age=31536000; includeSubDomains\". "
        "Nginx: add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always; "
        "Only enable this header once you are certain your entire site runs on HTTPS."
    ),
    (
        "X-Frame-Options",
        "Medium",
        "Protects against clickjacking attacks by preventing the page from being embedded in iframes.",
        "Add X-Frame-Options: DENY (or SAMEORIGIN if you need iframes from your own domain). "
        "Apache: Header always set X-Frame-Options DENY. "
        "Nginx: add_header X-Frame-Options DENY; "
        "Note: Modern browsers prefer the CSP frame-ancestors directive instead."
    ),
    (
        "X-Content-Type-Options",
        "Medium",
        "Prevents MIME-type sniffing, which can lead to XSS attacks.",
        "Add: X-Content-Type-Options: nosniff. This tells the browser not to guess content types. "
        "Apache: Header set X-Content-Type-Options nosniff. "
        "Nginx: add_header X-Content-Type-Options nosniff; "
        "Ensure your application always sets the correct Content-Type for all responses."
    ),
    (
        "X-XSS-Protection",
        "Low",
        "Legacy XSS filter for older browsers (modern sites rely on CSP instead).",
        "Add: X-XSS-Protection: 1; mode=block. This enables the browser's built-in XSS filter. "
        "Apache: Header set X-XSS-Protection \"1; mode=block\". "
        "Nginx: add_header X-XSS-Protection \"1; mode=block\"; "
        "For modern browsers, focus on a strong Content-Security-Policy instead."
    ),
    (
        "Referrer-Policy",
        "Low",
        "Controls how much referrer information is sent with requests, protecting user privacy.",
        "Add: Referrer-Policy: strict-origin-when-cross-origin (recommended). "
        "Other options: no-referrer (most private), same-origin (only send on same-site). "
        "Apache: Header set Referrer-Policy \"strict-origin-when-cross-origin\". "
        "Nginx: add_header Referrer-Policy \"strict-origin-when-cross-origin\";"
    ),
    (
        "Permissions-Policy",
        "Low",
        "Restricts which browser features (camera, microphone, location) the page can use.",
        "Add a Permissions-Policy header restricting unused browser APIs. Example: "
        "Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(). "
        "Apache: Header set Permissions-Policy \"camera=(), microphone=(), geolocation=()\". "
        "Nginx: add_header Permissions-Policy \"camera=(), microphone=(), geolocation=()\";"
    ),
]


def scan_headers(url: str) -> list:
    findings = []
    try:
        response = requests.get(url, timeout=10, verify=False, allow_redirects=True)
        headers = {k.lower(): v for k, v in response.headers.items()}

        present_headers = []
        missing_headers = []

        for header_name, risk, description, remediation in SECURITY_HEADERS:
            if header_name.lower() in headers:
                present_headers.append(header_name)
            else:
                missing_headers.append((header_name, risk, description, remediation))

        for header_name, risk, description, remediation in missing_headers:
            findings.append({
                "category": "Missing Security Header",
                "description": f"Missing header: {header_name}",
                "risk": risk,
                "details": description,
                "remediation": remediation,
            })

        if not missing_headers:
            findings.append({
                "category": "Security Headers",
                "description": "All recommended security headers are present.",
                "risk": "Low",
                "details": "Headers found: " + ", ".join(present_headers),
                "remediation": "Great job! Continue to regularly audit your headers as new security standards emerge.",
            })

        if not url.lower().startswith("https://"):
            findings.append({
                "category": "Transport Security",
                "description": "Website is not using HTTPS.",
                "risk": "High",
                "details": "HTTP connections are unencrypted and vulnerable to eavesdropping and MITM attacks.",
                "remediation": (
                    "1. Obtain a free SSL/TLS certificate from Let's Encrypt (letsencrypt.org) using Certbot. "
                    "2. Configure your web server to redirect all HTTP traffic to HTTPS (301 redirect). "
                    "3. Update all internal links and resources to use https://. "
                    "4. Enable the Strict-Transport-Security header after migration. "
                    "5. Test your SSL configuration at ssllabs.com/ssltest/."
                ),
            })

    except requests.exceptions.SSLError:
        findings.append({
            "category": "SSL/TLS",
            "description": "SSL certificate error detected.",
            "risk": "High",
            "details": "The website's SSL certificate could not be verified.",
            "remediation": (
                "1. Check your certificate expiry date (use openssl s_client -connect yourdomain.com:443). "
                "2. Renew your certificate from your certificate authority or use Let's Encrypt. "
                "3. Ensure the certificate chain is complete (intermediate certificates). "
                "4. Verify the certificate hostname matches your domain."
            ),
        })
    except requests.exceptions.ConnectionError:
        findings.append({
            "category": "Connectivity",
            "description": "Could not connect to the target URL.",
            "risk": "High",
            "details": "The scanner was unable to reach the website.",
            "remediation": "Verify the URL is correct and the website is online. Ensure your firewall isn't blocking outbound connections.",
        })
    except Exception as e:
        findings.append({
            "category": "Headers Scanner",
            "description": f"Unexpected error: {type(e).__name__}",
            "risk": "Low",
            "details": str(e),
            "remediation": "Check the URL format and try again.",
        })

    return findings
