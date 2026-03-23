#!/usr/bin/env python3
"""
Consolidates all WSTG 4.4 test outputs into a single HTML report.
"""

import argparse
import json
import os
from datetime import datetime, timezone


HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>WSTG 4.4 Authentication Testing Report</title>
<style>
  body {{ font-family: Arial, sans-serif; margin: 30px; background: #f5f5f5; color: #333; }}
  h1   {{ color: #c0392b; }}
  h2   {{ color: #2c3e50; border-bottom: 2px solid #2c3e50; padding-bottom:4px; }}
  h3   {{ color: #2980b9; }}
  .meta {{ background:#ecf0f1; padding:10px; border-radius:4px; margin-bottom:20px; }}
  .section {{ background:#fff; padding:20px; margin-bottom:20px;
              border-radius:6px; box-shadow:0 1px 3px rgba(0,0,0,.15); }}
  .pass {{ color:#27ae60; font-weight:bold; }}
  .fail {{ color:#e74c3c; font-weight:bold; }}
  .warn {{ color:#f39c12; font-weight:bold; }}
  table {{ border-collapse:collapse; width:100%; margin-top:10px; }}
  th    {{ background:#2c3e50; color:#fff; padding:8px; text-align:left; }}
  td    {{ padding:8px; border-bottom:1px solid #ddd; }}
  tr:nth-child(even) {{ background:#f9f9f9; }}
  pre   {{ background:#2c3e50; color:#ecf0f1; padding:12px;
           border-radius:4px; overflow-x:auto; font-size:12px; }}
  .badge {{ display:inline-block; padding:2px 8px; border-radius:12px;
            font-size:12px; font-weight:bold; }}
  .badge-pass {{ background:#27ae60; color:#fff; }}
  .badge-fail {{ background:#e74c3c; color:#fff; }}
  .badge-info {{ background:#3498db; color:#fff; }}
</style>
</head>
<body>
<h1>&#128274; WSTG 4.4 — Authentication Testing Report</h1>
<div class="meta">
  <strong>Target:</strong> {target}<br>
  <strong>Generated:</strong> {generated}
</div>

{sections}

</body>
</html>
"""

SECTION_TEMPLATE = """
<div class="section">
  <h2>{title}</h2>
  <p><strong>Status:</strong> <span class="{status_class}">{status_label}</span></p>
  {body}
</div>
"""


def load_json(path):
    try:
        with open(path) as f:
            return json.load(f)
    except Exception:
        return None


def issues_table(issues):
    if not issues:
        return "<p class='pass'>No issues found.</p>"
    rows = "".join(f"<tr><td>&#9888; {i}</td></tr>" for i in issues)
    return f"<table><tr><th>Finding</th></tr>{rows}</table>"


def build_sections(report_dir):
    sections_html = ""

    # 4.4.1 — sslscan
    ssl_txt = os.path.join(report_dir, "sslscan", "sslscan.txt")
    body = ""
    if os.path.exists(ssl_txt):
        with open(ssl_txt) as f:
            raw = f.read()
        fail_lines = [l for l in raw.splitlines() if any(w in l.lower() for w in ["sslv2","sslv3","rc4","export","null","enabled","warn"])]
        issues = fail_lines[:20]
        body = issues_table(issues)
        body += f"<details><summary>Raw sslscan output</summary><pre>{raw[:3000]}</pre></details>"
        status = "fail" if issues else "pass"
    else:
        body = "<p class='warn'>sslscan output not found.</p>"
        status = "warn"

    sections_html += SECTION_TEMPLATE.format(
        title="4.4.1 — Credentials Transported over Encrypted Channel",
        status_class=status, status_label=status.upper(), body=body)

    # 4.4.2 — nuclei default logins
    nl = os.path.join(report_dir, "nuclei", "default-logins.txt")
    body = ""
    if os.path.exists(nl):
        with open(nl) as f:
            content = f.read().strip()
        lines = [l for l in content.splitlines() if l.strip()]
        body = issues_table(lines) if lines else "<p class='pass'>No default credentials found.</p>"
        status = "fail" if lines else "pass"
    else:
        body = "<p class='warn'>nuclei output not found.</p>"
        status = "warn"

    sections_html += SECTION_TEMPLATE.format(
        title="4.4.2 — Default Credentials",
        status_class=status, status_label=status.upper(), body=body)

    # 4.4.3 — lockout
    lockout = load_json(os.path.join(report_dir, "lockout_test.json"))
    if lockout:
        issues = lockout.get("issues", [])
        if not lockout.get("pass"):
            issues.insert(0, f"No lockout detected after {len(lockout.get('attempts',[]))} attempts")
        body = issues_table(issues)
        status = "pass" if lockout.get("pass") else "fail"
    else:
        body = "<p class='warn'>Lockout test results not found.</p>"
        status = "warn"

    sections_html += SECTION_TEMPLATE.format(
        title="4.4.3 — Weak Lock-Out Mechanism",
        status_class=status, status_label=status.upper(), body=body)

    # 4.4.4 — auth bypass
    ab = os.path.join(report_dir, "nuclei", "auth-bypass.txt")
    body = ""
    if os.path.exists(ab):
        with open(ab) as f:
            content = f.read().strip()
        lines = [l for l in content.splitlines() if l.strip()]
        body = issues_table(lines) if lines else "<p class='pass'>No auth bypass found.</p>"
        status = "fail" if lines else "pass"
    else:
        body = "<p class='warn'>auth-bypass output not found.</p>"
        status = "warn"

    sections_html += SECTION_TEMPLATE.format(
        title="4.4.4 — Bypassing Authentication Schema",
        status_class=status, status_label=status.upper(), body=body)

    # 4.4.5 — cookies
    cookies = load_json(os.path.join(report_dir, "cookie_analysis.json"))
    if cookies:
        body = issues_table(cookies.get("issues", []))
        status = "pass" if cookies.get("pass") else "fail"
    else:
        body = "<p class='warn'>Cookie analysis results not found.</p>"
        status = "warn"

    sections_html += SECTION_TEMPLATE.format(
        title="4.4.5 — Vulnerable Remember Password (Cookie Security)",
        status_class=status, status_label=status.upper(), body=body)

    # 4.4.6 — cache
    cache_hdr = os.path.join(report_dir, "curl", "cache_headers.txt")
    body = ""
    if os.path.exists(cache_hdr):
        with open(cache_hdr) as f:
            headers = f.read().strip()
        body = f"<p>Cache-related headers found:</p><pre>{headers}</pre>"
        if not headers:
            body = "<p class='fail'>No Cache-Control/Pragma headers found on login page.</p>"
        status = "pass" if "no-store" in headers.lower() else "fail"
    else:
        body = "<p class='warn'>Cache header output not found.</p>"
        status = "warn"

    sections_html += SECTION_TEMPLATE.format(
        title="4.4.6 — Browser Cache Weaknesses",
        status_class=status, status_label=status.upper(), body=body)

    # 4.4.7 — password policy
    pp = load_json(os.path.join(report_dir, "password_policy.json"))
    if pp:
        body = issues_table(pp.get("issues", []))
        status = "pass" if pp.get("pass") else "fail"
    else:
        body = "<p class='warn'>Password policy test results not found.</p>"
        status = "warn"

    sections_html += SECTION_TEMPLATE.format(
        title="4.4.7 — Weak Password Policy",
        status_class=status, status_label=status.upper(), body=body)

    # 4.4.8 — security questions
    sq = os.path.join(report_dir, "nuclei", "secq-exposures.txt")
    if os.path.exists(sq):
        with open(sq) as f:
            lines = [l.strip() for l in f if l.strip()]
        body = issues_table(lines) if lines else "<p class='pass'>No exposures found.</p>"
        status = "fail" if lines else "pass"
    else:
        body = "<p class='warn'>Security questions scan results not found.</p>"
        status = "warn"

    sections_html += SECTION_TEMPLATE.format(
        title="4.4.8 — Weak Security Question / Answer",
        status_class=status, status_label=status.upper(), body=body)

    # 4.4.9 — password reset
    reset = load_json(os.path.join(report_dir, "reset_enum.json"))
    if reset:
        body = issues_table(reset.get("findings", []))
        if reset.get("reset_endpoints_found"):
            body += "<p>Reset endpoints found: " + ", ".join(f"<code>{e}</code>" for e in reset["reset_endpoints_found"]) + "</p>"
        status = "pass" if reset.get("pass") else "fail"
    else:
        body = "<p class='warn'>Password reset test results not found.</p>"
        status = "warn"

    sections_html += SECTION_TEMPLATE.format(
        title="4.4.9 — Weak Password Change / Reset",
        status_class=status, status_label=status.upper(), body=body)

    # 4.4.10 — alt channels
    ac = os.path.join(report_dir, "nuclei", "alt-channel.txt")
    if os.path.exists(ac):
        with open(ac) as f:
            lines = [l.strip() for l in f if l.strip()]
        body = issues_table(lines) if lines else "<p class='pass'>No alternative channel issues found.</p>"
        status = "fail" if lines else "pass"
    else:
        body = "<p class='warn'>Alternative channel scan results not found.</p>"
        status = "warn"

    sections_html += SECTION_TEMPLATE.format(
        title="4.4.10 — Weaker Authentication in Alternative Channel",
        status_class=status, status_label=status.upper(), body=body)

    return sections_html


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="WSTG 4.4 HTML Report Generator")
    parser.add_argument("--report-dir", required=True)
    parser.add_argument("--target",     required=True)
    parser.add_argument("--output",     required=True)
    args = parser.parse_args()

    sections = build_sections(args.report_dir)
    html = HTML_TEMPLATE.format(
        target=args.target,
        generated=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        sections=sections,
    )

    with open(args.output, "w") as f:
        f.write(html)

    print(f"Report written to: {args.output}")
