import re
from urllib.parse import urlparse
from config import SECURITY_HEADERS_SPEC


def evaluate_header_strength(header_name, value):
    """Evaluate if a present security header has weak/misconfigured directives."""
    val_lower = value.lower()
    if header_name == "Content-Security-Policy":
        if "*" in val_lower or "'unsafe-inline'" in val_lower or "'unsafe-eval'" in val_lower:
            return "WEAK", "CSP contains permissive directives (*, 'unsafe-inline', or 'unsafe-eval')."
    elif header_name == "X-Frame-Options":
        if val_lower.strip() not in ("deny", "sameorigin"):
            return "WEAK", f"Unrecognized X-Frame-Options value '{value}'. Use DENY or SAMEORIGIN."
    elif header_name == "X-Content-Type-Options":
        if val_lower.strip() != "nosniff":
            return "WEAK", f"Expected 'nosniff', got '{value}'."
    elif header_name == "Strict-Transport-Security":
        match = re.search(r"max-age=(\d+)", val_lower)
        if not match or int(match.group(1)) < 15552000:
            return "WEAK", "HSTS max-age is missing or shorter than recommended 180 days (15552000s)."
    return "PASS", None


def scan_security_headers(initial_res):
    findings = []
    headers_status_table = []
    target_url = initial_res.url
    response_headers = {k.lower(): v for k, v in initial_res.headers.items()}

    for header_name, spec in SECURITY_HEADERS_SPEC.items():
        value = response_headers.get(header_name.lower())
        if not value:
            headers_status_table.append({
                "name": header_name,
                "status": "MISSING",
                "value": "Not present in HTTP Response"
            })
            findings.append({
                "category": "Security Headers",
                "title": f"Missing {header_name} Header",
                "severity": spec["severity"],
                "location": target_url,
                "method": "GET",
                "payload": "N/A",
                "raw_request": f"GET {urlparse(target_url).path or '/'} HTTP/1.1\nHost: {urlparse(target_url).netloc}",
                "evidence": f"HTTP/1.1 {initial_res.status_code} (Header '{header_name}' absent in Response Headers)",
                "description": spec["description"],
                "remediation": spec["remediation"]
            })
        else:
            status, weak_reason = evaluate_header_strength(header_name, value)
            headers_status_table.append({
                "name": header_name,
                "status": status,
                "value": value
            })
            if status == "WEAK":
                findings.append({
                    "category": "Security Headers",
                    "title": f"Weak {header_name} Configuration",
                    "severity": "Low",
                    "location": target_url,
                    "method": "GET",
                    "payload": "N/A",
                    "raw_request": f"GET {urlparse(target_url).path or '/'} HTTP/1.1\nHost: {urlparse(target_url).netloc}",
                    "evidence": f"{header_name}: {value}",
                    "description": weak_reason,
                    "remediation": spec["remediation"]
                })

    return findings, headers_status_table