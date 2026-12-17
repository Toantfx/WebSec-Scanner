import time
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
import requests
from config import XSS_PAYLOADS
from core.crawler import build_request_headers, extract_evidence_snippet


def scan_reflected_xss(parameterized_urls, discovered_forms, custom_cookie="", delay_sec=0.0):
    findings = []
    req_headers = build_request_headers(custom_cookie)

    for link in parameterized_urls:
        parsed = urlparse(link)
        orig_params = parse_qs(parsed.query)
        for param_name in orig_params:
            for payload in XSS_PAYLOADS:
                test_params = {k: v[0] for k, v in orig_params.items()}
                test_params[param_name] = payload
                test_url = urlunparse(parsed._replace(query=urlencode(test_params)))
                try:
                    if delay_sec > 0:
                        time.sleep(delay_sec)
                    res = requests.get(test_url, headers=req_headers, timeout=6, verify=False)
                    if payload in res.text:
                        parsed_test = urlparse(test_url)
                        findings.append({
                            "category": "Cross-Site Scripting (XSS)",
                            "title": f"Reflected XSS in Parameter '{param_name}'",
                            "severity": "High",
                            "location": link,
                            "method": "GET",
                            "payload": payload,
                            "raw_request": f"GET {parsed_test.path}?{parsed_test.query} HTTP/1.1\nHost: {parsed_test.netloc}",
                            "evidence": extract_evidence_snippet(res.text, payload),
                            "description": "Injected script payload was reflected verbatim in the HTML response without entity encoding.",
                            "remediation": "Apply HTML Entity Encoding on all user-supplied output and enforce a strict Content-Security-Policy."
                        })
                        break
                except Exception:
                    pass

    for form in discovered_forms:
        for field_name in form["inputs"]:
            for payload in XSS_PAYLOADS:
                form_data = {f: "test" for f in form["inputs"]}
                form_data[field_name] = payload
                try:
                    if delay_sec > 0:
                        time.sleep(delay_sec)
                    if form["method"] == "POST":
                        res = requests.post(form["action"], data=form_data, headers=req_headers, timeout=6, verify=False)
                    else:
                        res = requests.get(form["action"], params=form_data, headers=req_headers, timeout=6, verify=False)
                    if payload in res.text:
                        parsed_act = urlparse(res.url)
                        req_str = (
                            f"POST {parsed_act.path or '/'} HTTP/1.1\nHost: {parsed_act.netloc}\nBody: {urlencode(form_data)}"
                            if form["method"] == "POST"
                            else f"GET {parsed_act.path or '/'}?{parsed_act.query} HTTP/1.1\nHost: {parsed_act.netloc}"
                        )
                        findings.append({
                            "category": "Cross-Site Scripting (XSS)",
                            "title": f"Reflected XSS in Form Field '{field_name}'",
                            "severity": "High",
                            "location": form["action"],
                            "method": form["method"],
                            "payload": payload,
                            "raw_request": req_str,
                            "evidence": extract_evidence_snippet(res.text, payload),
                            "description": f"Input submitted to '{field_name}' was reflected unescaped in the HTML response.",
                            "remediation": "Encode special HTML characters (<, >, &, \", ') before rendering user input in templates."
                        })
                        break
                except Exception:
                    pass

    return findings