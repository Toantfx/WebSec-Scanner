from datetime import datetime
import urllib3
from flask import Flask, request, render_template, make_response, redirect, url_for

from database import (
    init_db,
    get_previous_score,
    save_scan_result,
    get_scan_history,
    get_scan_by_id,
    clear_all_history,
)
from report_generator import build_html_report
from core.crawler import crawl_links_and_forms
from core.header_scanner import scan_security_headers
from core.sqli_scanner import scan_sqli
from core.xss_scanner import scan_reflected_xss

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

app = Flask(__name__)
init_db()


@app.route("/", methods=["GET"])
def index():
    return render_template(
        "index.html",
        default_url="http://127.0.0.1:5000",
        result=None,
        error_message="",
        history_list=get_scan_history(),
    )


@app.route("/clear-history")
def clear_history():
    clear_all_history()
    return redirect(url_for("index"))


@app.route("/scan", methods=["POST"])
def run_scan():
    target_url = request.form.get("target_url", "").strip()
    if not target_url.startswith(("http://", "https://")):
        target_url = "http://" + target_url

    check_sqli = "check_sqli" in request.form
    check_xss = "check_xss" in request.form
    check_headers = "check_headers" in request.form

    # Advanced scan options
    max_pages = int(request.form.get("max_pages", 12))
    custom_cookie = request.form.get("custom_cookie", "")
    delay_sec = float(request.form.get("delay_sec", 0.0))

    try:
        prev_score = get_previous_score(target_url)
        visited_pages, param_urls, forms_list, server_info, initial_res = crawl_links_and_forms(
            target_url, max_pages=max_pages, custom_cookie=custom_cookie, delay_sec=delay_sec
        )

        all_findings = []
        headers_table = []

        if check_headers:
            header_issues, headers_table = scan_security_headers(initial_res)
            all_findings.extend(header_issues)
        if check_sqli:
            all_findings.extend(scan_sqli(param_urls, forms_list, custom_cookie=custom_cookie, delay_sec=delay_sec))
        if check_xss:
            all_findings.extend(scan_reflected_xss(param_urls, forms_list, custom_cookie=custom_cookie, delay_sec=delay_sec))

        count_high = sum(1 for i in all_findings if i["severity"] == "High")
        count_medium = sum(1 for i in all_findings if i["severity"] == "Medium")
        count_low = sum(1 for i in all_findings if i["severity"] == "Low")
        security_score = max(0, 100 - (count_high * 20 + count_medium * 10 + count_low * 5))
        score_delta = (security_score - prev_score) if prev_score is not None else None

        result = {
            "target_url": target_url,
            "scan_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "server_info": server_info,
            "pages_crawled": len(visited_pages),
            "urls_count": len(param_urls),
            "forms_count": len(forms_list),
            "param_urls_list": param_urls,
            "forms_list": forms_list,
            "headers_table": headers_table,
            "total_vulns": len(all_findings),
            "count_high": count_high,
            "count_medium": count_medium,
            "count_low": count_low,
            "security_score": security_score,
            "score_delta": score_delta,
            "findings": all_findings,
        }
    except Exception as e:
        return render_template(
            "index.html",
            default_url=target_url,
            result=None,
            error_message=f"Unable to connect to target URL ({str(e)}). Please verify the URL or network status.",
            history_list=get_scan_history(),
        )

    new_id = save_scan_result(result)
    return render_template(
        "index.html",
        default_url=target_url,
        result=result,
        record_id=new_id,
        error_message="",
        history_list=get_scan_history(),
    )


@app.route("/view/<int:record_id>")
def view_record(record_id):
    result = get_scan_by_id(record_id)
    if not result:
        return redirect(url_for("index"))
    return render_template(
        "index.html",
        default_url=result["target_url"],
        result=result,
        record_id=record_id,
        error_message="",
        history_list=get_scan_history(),
    )


@app.route("/export-report/<int:record_id>")
def export_report(record_id):
    res_data = get_scan_by_id(record_id)
    if not res_data:
        return redirect(url_for("index"))

    report_html = build_html_report(res_data)
    response = make_response(report_html)
    response.headers["Content-Disposition"] = f"attachment; filename=security_report_{record_id}.html"
    response.headers["Content-Type"] = "text/html; charset=utf-8"
    return response


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8080, debug=False)