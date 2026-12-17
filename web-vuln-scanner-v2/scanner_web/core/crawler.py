import re
import time
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup
from config import BROWSER_HEADERS


def classify_environment(target_url):
    host = urlparse(target_url).hostname or ""
    if host in ("127.0.0.1", "localhost", "::1") or host.startswith("192.168.") or host.startswith("10."):
        return "Localhost / Internal Lab"
    if any(k in host for k in ("ngrok", "trycloudflare", "loca.lt")):
        return "Public Tunnel (Local Expose)"
    if any(k in host for k in ("vercel.app", "netlify.app", "onrender.com", "github.io", "herokuapp.com", "fly.dev", "railway.app")):
        return "Cloud Hosting Platform"
    return "Public Domain / Standalone Server"


def extract_evidence_snippet(html_content, keyword, padding=90):
    idx = html_content.lower().find(keyword.lower())
    if idx == -1:
        return "Unable to extract exact HTML snippet."
    start = max(0, idx - padding)
    end = min(len(html_content), idx + len(keyword) + padding)
    snippet = re.sub(r"\s+", " ", html_content[start:end]).strip()
    return f"...{snippet}..."


def build_request_headers(custom_cookie=""):
    headers = dict(BROWSER_HEADERS)
    if custom_cookie.strip():
        headers["Cookie"] = custom_cookie.strip()
    return headers


def crawl_links_and_forms(root_url, max_pages=12, custom_cookie="", delay_sec=0.0):
    req_headers = build_request_headers(custom_cookie)
    initial_res = requests.get(root_url, headers=req_headers, timeout=8, verify=False, allow_redirects=True)
    final_url = initial_res.url
    root_netloc = urlparse(final_url).netloc

    server_info = {
        "actual_url": final_url,
        "status_code": initial_res.status_code,
        "server": initial_res.headers.get("Server", "Not Disclosed"),
        "protocol": urlparse(final_url).scheme.upper(),
        "environment": classify_environment(final_url),
    }

    queue = [final_url]
    visited = set()
    parameterized_urls = set()
    discovered_forms = []
    seen_forms = set()

    if urlparse(root_url).query:
        parameterized_urls.add(root_url)
    if urlparse(final_url).query:
        parameterized_urls.add(final_url)

    while queue and len(visited) < max_pages:
        current_url = queue.pop(0)
        if current_url in visited:
            continue
        visited.add(current_url)

        try:
            if current_url == final_url:
                res = initial_res
            else:
                if delay_sec > 0:
                    time.sleep(delay_sec)
                res = requests.get(current_url, headers=req_headers, timeout=6, verify=False, allow_redirects=True)

            content_type = res.headers.get("Content-Type", "").lower()
            if "text/html" not in content_type and content_type != "":
                continue

            soup = BeautifulSoup(res.text, "html.parser")

            for anchor in soup.find_all("a", href=True):
                full_link = urljoin(current_url, anchor["href"]).split("#")[0]
                parsed = urlparse(full_link)
                if parsed.netloc == root_netloc and parsed.scheme in ("http", "https"):
                    if parsed.query:
                        parameterized_urls.add(full_link)
                    if full_link not in visited and full_link not in queue:
                        queue.append(full_link)

            for form in soup.find_all("form"):
                action = form.get("action") or current_url
                action_url = urljoin(current_url, action)
                method = form.get("method", "GET").upper()

                fields = []
                for inp in form.find_all(["input", "textarea", "select"]):
                    field_name = inp.get("name")
                    field_type = inp.get("type", "text").lower()
                    if field_name and field_type not in ("submit", "button", "reset", "image", "hidden"):
                        fields.append(field_name)

                signature = (action_url, method, tuple(fields))
                if fields and signature not in seen_forms:
                    seen_forms.add(signature)
                    discovered_forms.append({
                        "action": action_url,
                        "method": method,
                        "inputs": fields
                    })
        except Exception:
            continue

    return list(visited), list(parameterized_urls), discovered_forms, server_info, initial_res