"""
scanner/sqli_scanner.py
-----------------------
Checks for SQL Injection indicators.
Each finding includes a 'remediation' field with actionable fix steps.
"""

import requests
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse

SQL_ERROR_SIGNATURES = [
    "you have an error in your sql syntax",
    "warning: mysql",
    "unclosed quotation mark",
    "quoted string not properly terminated",
    "ora-",
    "microsoft ole db provider for sql server",
    "odbc sql server driver",
    "postgresql error",
    "pg_query()",
    "sqlite3.operationalerror",
    "syntax error",
    "mysql_fetch",
    "mysql_num_rows",
    "com.mysql.jdbc",
    "division by zero",
    "sql command not properly ended",
]

SQLI_PAYLOADS = ["'", "''", "`", "1 OR 1=1", "1' OR '1'='1"]


def _build_test_urls(url: str) -> list:
    parsed = urlparse(url)
    params = parse_qs(parsed.query)
    test_urls = []
    if not params:
        for payload in SQLI_PAYLOADS[:2]:
            q = urlencode({"id": [payload]}, doseq=True)
            test_urls.append(urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, q, "")))
    else:
        for payload in SQLI_PAYLOADS[:2]:
            injected = {k: [payload] for k in params}
            q = urlencode(injected, doseq=True)
            test_urls.append(urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, q, "")))
    return test_urls


def scan_sqli(url: str) -> list:
    findings = []
    try:
        test_urls = _build_test_urls(url)
        vulnerable = False

        for test_url in test_urls:
            try:
                response = requests.get(test_url, timeout=10, verify=False, allow_redirects=True)
                body = response.text.lower()
                matched = [sig for sig in SQL_ERROR_SIGNATURES if sig in body]
                if matched:
                    vulnerable = True
                    findings.append({
                        "category": "SQL Injection",
                        "description": "SQL error messages detected in server response.",
                        "risk": "High",
                        "details": (
                            f"The server returned a database error when a SQL injection payload was submitted. "
                            f"Error patterns found: {', '.join(matched[:3])}."
                        ),
                        "remediation": (
                            "1. Use Parameterised Queries (Prepared Statements) — NEVER concatenate user input into SQL strings. "
                            "   Python/Flask example: cursor.execute('SELECT * FROM users WHERE id = %s', (user_id,)) "
                            "2. Use an ORM like SQLAlchemy which handles escaping automatically. "
                            "3. Apply the Principle of Least Privilege — your DB user should only have SELECT/INSERT/UPDATE, never DROP. "
                            "4. Disable verbose database error messages in production (hide stack traces). "
                            "5. Validate and whitelist all input: reject values that don't match expected format. "
                            "6. Consider a Web Application Firewall (WAF) as an additional layer."
                        ),
                    })
                    break
            except requests.exceptions.ConnectionError:
                pass

        if not vulnerable:
            parsed = urlparse(url)
            if parse_qs(parsed.query):
                findings.append({
                    "category": "SQL Injection",
                    "description": "No obvious SQL error messages detected.",
                    "risk": "Low",
                    "details": "Basic SQL injection probes did not trigger visible database errors. Blind SQLi cannot be ruled out.",
                    "remediation": (
                        "Ensure you are using parameterised queries throughout your codebase. "
                        "Run a dedicated SQL injection scanner (e.g. sqlmap) in a test environment for deeper analysis."
                    ),
                })
            else:
                findings.append({
                    "category": "SQL Injection",
                    "description": "No URL parameters found. Basic SQLi test performed on dummy param.",
                    "risk": "Low",
                    "details": "The target URL has no query parameters. Dynamic pages with user input should be tested separately.",
                    "remediation": (
                        "For any page that accepts user input (forms, search fields, login pages), "
                        "always use parameterised queries or an ORM. Never interpolate user input directly into SQL."
                    ),
                })

    except Exception as e:
        findings.append({
            "category": "SQLi Scanner",
            "description": f"Error during SQL injection scan: {type(e).__name__}",
            "risk": "Low",
            "details": str(e),
            "remediation": "Check URL format and try again.",
        })

    return findings
