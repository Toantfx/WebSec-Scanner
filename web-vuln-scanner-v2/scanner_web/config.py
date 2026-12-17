BROWSER_HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
}

# 1. Error-based SQL Injection Payloads & DBMS Error Signatures
SQLI_ERROR_PAYLOADS = ["'", "\"", "' OR '1'='1", "1' ORDER BY 10--", "') OR ('1'='1"]
SQL_ERROR_SIGNATURES = [
    "sqlite error", "sqlite3.operationalerror", "sqlite syntax error", "unrecognized token",
    "syntax error", "mysql_fetch", "you have an error in your sql syntax",
    "warning: mysql", "ora-01756", "postgresql", "pg_query()",
    "sqlstate", "odbc microsoft access driver", "unclosed quotation mark"
]

# 2. Reflected XSS Payloads
XSS_PAYLOADS = [
    "<script>alert('XSS_TEST')</script>",
    "\"><script>alert(1)</script>",
    "<img src=x onerror=alert('XSS')>",
    "<svg/onload=alert('XSS')>",
]

# 3. 4 Core HTTP Security Headers Specification
SECURITY_HEADERS_SPEC = {
    "Content-Security-Policy": {
        "severity": "Medium",
        "description": "Missing Content-Security-Policy (CSP) header. The browser cannot restrict untrusted script or resource origins.",
        "remediation": "Add header: Content-Security-Policy: default-src 'self';"
    },
    "X-Frame-Options": {
        "severity": "Medium",
        "description": "Missing X-Frame-Options header. The web page can be embedded inside an iframe (Clickjacking risk).",
        "remediation": "Configure header: X-Frame-Options: DENY or SAMEORIGIN."
    },
    "X-Content-Type-Options": {
        "severity": "Low",
        "description": "Missing X-Content-Type-Options header. Browsers may perform MIME-type sniffing on response payloads.",
        "remediation": "Set header: X-Content-Type-Options: nosniff."
    },
    "Strict-Transport-Security": {
        "severity": "Medium",
        "description": "Missing HTTP Strict Transport Security (HSTS) header. HTTPS enforcement is not configured.",
        "remediation": "Add header: Strict-Transport-Security: max-age=31536000; includeSubDomains."
    },
}