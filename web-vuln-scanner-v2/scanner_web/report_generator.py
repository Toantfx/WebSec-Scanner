import html


def build_html_report(res_data):
    rows_html = ""
    for idx, item in enumerate(res_data.get("findings", []), 1):
        p_esc = html.escape(item.get("payload", "N/A"))
        ev_esc = html.escape(item.get("evidence", ""))
        rows_html += f"""
        <tr>
            <td>{idx}</td>
            <td><strong>{item['title']}</strong><br><small>{item['category']}</small></td>
            <td>{item['severity']}</td>
            <td><code>{item['location']}</code> ({item['method']})</td>
            <td>
                {item['description']}<br>
                <strong>Payload:</strong> <code>{p_esc}</code><br>
                <strong>Evidence:</strong> <code>{ev_esc}</code><br>
                <strong>Remediation:</strong> {item['remediation']}
            </td>
        </tr>"""

    if not rows_html:
        rows_html = "<tr><td colspan='5' style='text-align:center;color:green;font-weight:bold;'>No security vulnerabilities detected.</td></tr>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Web Security Assessment Report</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 40px; color: #1e293b; }}
        h1 {{ color: #0f172a; border-bottom: 2px solid #0284c7; padding-bottom: 8px; }}
        table {{ width: 100%; border-collapse: collapse; margin-top: 20px; }}
        th, td {{ border: 1px solid #cbd5e1; padding: 10px; text-align: left; vertical-align: top; }}
        th {{ background: #0f172a; color: #fff; }}
        code {{ background: #f1f5f9; padding: 2px 5px; border-radius: 4px; word-break: break-all; }}
    </style>
</head>
<body>
    <h1>WEB APPLICATION VULNERABILITY ASSESSMENT REPORT</h1>
    <p><strong>Target URL:</strong> {res_data['target_url']} | <strong>Scan Timestamp:</strong> {res_data['scan_time']}</p>
    <p><strong>Security Score:</strong> {res_data['security_score']}/100 | <strong>Total Issues Found:</strong> {res_data['total_vulns']}</p>
    <table>
        <tr>
            <th>#</th>
            <th>Vulnerability</th>
            <th>Severity</th>
            <th>Endpoint</th>
            <th>Technical Details, Evidence & Remediation</th>
        </tr>
        {rows_html}
    </table>
</body>
</html>"""