import time
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
import requests
from config import SQLI_ERROR_PAYLOADS, SQL_ERROR_SIGNATURES
from core.crawler import build_request_headers, extract_evidence_snippet


def scan_sqli(parameterized_urls, discovered_forms, custom_cookie="", delay_sec=0.0):
    findings = []
    req_headers = build_request_headers(custom_cookie)

    # 1. Scan URL Query Parameters (Error-based + Boolean-based Blind Differential)
    for link in parameterized_urls:
        parsed = urlparse(link)
        orig_params = parse_qs(parsed.query)
        for param_name in orig_params:
            error_detected = False

            # Phase A: Error-based SQL Injection
            for payload in SQLI_ERROR_PAYLOADS:
                test_params = {k: v[0] for k, v in orig_params.items()}
                test_params[param_name] = test_params[param_name] + payload
                test_url = urlunparse(parsed._replace(query=urlencode(test_params)))
                try:
                    if delay_sec > 0:
                        time.sleep(delay_sec)
                    res = requests.get(test_url, headers=req_headers, timeout=6, verify=False)
                    body_lower = res.text.lower()
                    for sig in SQL_ERROR_SIGNATURES:
                        if sig in body_lower:
                            parsed_test = urlparse(test_url)
                            findings.append({
                                "category": "SQL Injection",
                                "title": f"Error-based SQL Injection in Parameter '{param_name}'",
                                "severity": "High",
                                "location": link,
                                "method": "GET",
                                "payload": payload,
                                "raw_request": f"GET {parsed_test.path}?{parsed_test.query} HTTP/1.1\nHost: {parsed_test.netloc}",
                                "evidence": extract_evidence_snippet(res.text, sig),
                                "description": f"Database error signature ('{sig}') exposed in HTTP response when injecting SQL syntax characters.",
                                "remediation": "Use Parameterized Queries (Prepared Statements) and suppress verbose database errors."
                            })
                            error_detected = True
                            break
                    if error_detected:
                        break
                except Exception:
                    pass

            # Phase B: Boolean-based Blind SQL Injection (if no verbose SQL error exposed)
            if not error_detected:
                try:
                    base_res = requests.get(link, headers=req_headers, timeout=6, verify=False)
                    true_params = {k: v[0] for k, v in orig_params.items()}
                    false_params = {k: v[0] for k, v in orig_params.items()}
                    true_params[param_name] = true_params[param_name] + " AND 1=1"
                    false_params[param_name] = false_params[param_name] + " AND 1=2"

                    true_url = urlunparse(parsed._replace(query=urlencode(true_params)))
                    false_url = urlunparse(parsed._replace(query=urlencode(false_params)))

                    true_res = requests.get(true_url, headers=req_headers, timeout=6, verify=False)
                    false_res = requests.get(false_url, headers=req_headers, timeout=6, verify=False)

                    len_base = len(base_res.text)
                    len_true = len(true_res.text)
                    len_false = len(false_res.text)

                    # True condition closely matches baseline while False condition alters response length significantly
                    if (
                        true_res.status_code == 200
                        and false_res.status_code == 200
                        and abs(len_true - len_base) <= 25
                        and abs(len_true - len_false) >= 60
                    ):
                        parsed_false = urlparse(false_url)
                        findings.append({
                            "category": "SQL Injection",
                            "title": f"Boolean-based Blind SQL Injection in Parameter '{param_name}'",
                            "severity": "High",
                            "location": link,
                            "method": "GET",
                            "payload": "AND 1=1 / AND 1=2",
                            "raw_request": f"GET {parsed_false.path}?{parsed_false.query} HTTP/1.1\nHost: {parsed_false.netloc}",
                            "evidence": f"Differential Response Length -> Baseline: {len_base}B | TRUE (AND 1=1): {len_true}B | FALSE (AND 1=2): {len_false}B",
                            "description": "Application returned distinct content lengths for TRUE vs. FALSE boolean SQL conditions despite suppressing SQL error messages.",
                            "remediation": "Use Parameterized Queries (Prepared Statements) and enforce strict numeric/type casting."
                        })
                except Exception:
                    pass

    # 2. Scan HTML Forms (GET & POST)
    for form in discovered_forms:
        for field_name in form["inputs"]:
            for payload in SQLI_ERROR_PAYLOADS:
                form_data = {f: "test" for f in form["inputs"]}
                form_data[field_name] = payload
                try:
                    if delay_sec > 0:
                        time.sleep(delay_sec)
                    if form["method"] == "POST":
                        res = requests.post(form["action"], data=form_data, headers=req_headers, timeout=6, verify=False)
                    else:
                        res = requests.get(form["action"], params=form_data, headers=req_headers, timeout=6, verify=False)
                    body_lower = res.text.lower()
                    detected = False
                    for sig in SQL_ERROR_SIGNATURES:
                        if sig in body_lower:
                            parsed_act = urlparse(res.url)
                            req_str = (
                                f"POST {parsed_act.path or '/'} HTTP/1.1\nHost: {parsed_act.netloc}\nBody: {urlencode(form_data)}"
                                if form["method"] == "POST"
                                else f"GET {parsed_act.path or '/'}?{parsed_act.query} HTTP/1.1\nHost: {parsed_act.netloc}"
                            )
                            findings.append({
                                "category": "SQL Injection",
                                "title": f"Error-based SQL Injection in Form Field '{field_name}'",
                                "severity": "High",
                                "location": form["action"],
                                "method": form["method"],
                                "payload": payload,
                                "raw_request": req_str,
                                "evidence": extract_evidence_snippet(res.text, sig),
                                "description": f"Form submission ({form['method']}) triggered a database syntax error ('{sig}').",
                                "remediation": "Use Parameterized Queries for all database operations and validate input types."
                            })
                            detected = True
                            break
                    if detected:
                        break
                except Exception:
                    pass

    return findings