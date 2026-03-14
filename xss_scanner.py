"""
scanner/xss_scanner.py
----------------------
Tests for reflected XSS vulnerabilities and inline event handlers.
Each finding includes a 'remediation' field with actionable fix steps.
"""

import requests
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
from bs4 import BeautifulSoup

XSS_PROBE = "<xss-test-antigravity>"


def _inject_probe(url: str) -> list:
    parsed = urlparse(url)
    params = parse_qs(parsed.query)
    if not params:
        params = {"q": [XSS_PROBE]}
    else:
        params = {k: [XSS_PROBE] for k in params}
    injected_query = urlencode(params, doseq=True)
    injected_url = urlunparse(
        (parsed.scheme, parsed.netloc, parsed.path, parsed.params, injected_query, "")
    )
    return [injected_url]


def scan_xss(url: str) -> list:
    findings = []
    try:
        test_urls = _inject_probe(url)
        reflected = False
        probe_lower = XSS_PROBE.lower()

        for test_url in test_urls:
            response = requests.get(test_url, timeout=10, verify=False, allow_redirects=True)
            body = response.text.lower()
            if probe_lower in body:
                reflected = True
                findings.append({
                    "category": "Cross-Site Scripting (XSS)",
                    "description": "Reflected XSS probe detected in server response.",
                    "risk": "High",
                    "details": (
                        f"The server reflected the input '{XSS_PROBE}' back in the response "
                        f"without sanitisation. An attacker could inject malicious scripts "
                        f"that execute in a victim's browser."
                    ),
                    "remediation": (
                        "1. NEVER trust user input — always sanitise and encode output. "
                        "2. Use your framework's built-in output encoding (e.g. Jinja2 auto-escaping in Flask). "
                        "3. Implement a strong Content-Security-Policy header to block inline scripts. "
                        "4. Use libraries like bleach (Python) or DOMPurify (JavaScript) to sanitise HTML. "
                        "5. Set the HttpOnly and Secure flags on all session cookies. "
                        "6. Validate and whitelist allowed input characters on the server side."
                    ),
                })

        # Passive: check for inline event handlers in page HTML
        try:
            response = requests.get(url, timeout=10, verify=False)
            soup = BeautifulSoup(response.text, "html.parser")
            inline_handlers = []
            for tag in soup.find_all(True):
                for attr in tag.attrs:
                    if attr.lower().startswith("on"):
                        inline_handlers.append(f"<{tag.name} {attr}=...>")
            if inline_handlers:
                findings.append({
                    "category": "Cross-Site Scripting (XSS)",
                    "description": f"Inline JavaScript event handlers found ({len(inline_handlers)} total).",
                    "risk": "Medium",
                    "details": (
                        "Inline event handlers can be dangerous if they include user-controlled data. "
                        "Examples: " + ", ".join(inline_handlers[:5])
                    ),
                    "remediation": (
                        "1. Move JavaScript out of HTML attributes into separate .js files. "
                        "2. Use addEventListener() in JavaScript instead of inline onclick=, onmouseover= etc. "
                        "3. Add a strict Content-Security-Policy that forbids 'unsafe-inline'. "
                        "4. Review each inline handler to ensure no user data reaches it unescaped."
                    ),
                })
        except Exception:
            pass

        if not reflected and not findings:
            findings.append({
                "category": "Cross-Site Scripting (XSS)",
                "description": "No reflected XSS detected with basic probe.",
                "risk": "Low",
                "details": "The XSS probe was not reflected in the server response. DOM-based or stored XSS requires deeper testing.",
                "remediation": (
                    "Continue best practices: always HTML-encode output, implement CSP, "
                    "and conduct regular manual code reviews and penetration tests."
                ),
            })

    except requests.exceptions.ConnectionError:
        findings.append({
            "category": "XSS Scanner",
            "description": "Could not connect for XSS testing.",
            "risk": "Low",
            "details": "Connection error during XSS probe.",
            "remediation": "Verify the URL is correct and the site is reachable.",
        })
    except Exception as e:
        findings.append({
            "category": "XSS Scanner",
            "description": f"Error during XSS scan: {type(e).__name__}",
            "risk": "Low",
            "details": str(e),
            "remediation": "Check URL format and try again.",
        })

    return findings
