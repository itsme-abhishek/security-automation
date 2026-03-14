#!/usr/bin/env python3
"""
aggregate_reports.py
Merges nikto XML, sqlmap dirs, testssl JSON, hydra TXT,
and custom JSON into a single final_report.html
"""
import argparse, json, os, re, glob, html
from datetime import datetime

STATUS_COLOR = {"PASS":"#2ecc71","FAIL":"#e74c3c","WARN":"#f39c12","INFO":"#3498db"}

# ── Parsers ────────────────────────────────────────────────────
def parse_custom_json(report_dir):
    path = os.path.join(report_dir, "custom_auth_report.json")
    if not os.path.exists(path):
        return []
    with open(path) as f:
        return json.load(f)

def parse_testssl_json(report_dir):
    path = os.path.join(report_dir, "testssl_report.json")
    if not os.path.exists(path):
        return []
    findings = []
    try:
        with open(path) as f:
            data = json.load(f)
        for entry in data.get("scanResult",[{}])[0].get("serverDefaults",[]):
            sev = entry.get("severity","INFO").upper()
            status = "FAIL" if sev in ("HIGH","CRITICAL") else "WARN" if sev=="MEDIUM" else "INFO"
            findings.append({
                "id": "WSTG-ATHN-01",
                "name": f"TLS: {entry.get('id','')}",
                "status": status,
                "detail": entry.get("finding",""),
                "remediation": ""
            })
    except Exception as e:
        findings.append({"id":"WSTG-ATHN-01","name":"testssl.sh parse error",
                         "status":"WARN","detail":str(e),"remediation":""})
    return findings

def parse_hydra_txt(report_dir):
    findings = []
    for fname in ["hydra_default_creds.txt", "hydra_lockout_probe.txt"]:
        path = os.path.join(report_dir, fname)
        if not os.path.exists(path):
            continue
        with open(path) as f:
            content = f.read()
        creds = re.findall(r'login:\s*(\S+)\s+password:\s*(\S+)', content)
        if creds:
            for user, pwd in creds:
                findings.append({
                    "id": "WSTG-ATHN-02",
                    "name": f"Hydra: credential accepted",
                    "status": "FAIL",
                    "detail": f"Valid credential found – user: {user}  password: {pwd}",
                    "remediation": "Remove default credentials and enforce strong password policy."
                })
        else:
            findings.append({
                "id": "WSTG-ATHN-02",
                "name": f"Hydra: {fname}",
                "status": "PASS",
                "detail": "No credentials accepted from wordlist.",
                "remediation": ""
            })
    return findings

def parse_nikto_xml(report_dir):
    path = os.path.join(report_dir, "nikto_report.xml")
    findings = []
    if not os.path.exists(path):
        return findings
    try:
        import xml.etree.ElementTree as ET
        tree = ET.parse(path)
        for item in tree.iter("item"):
            desc = item.findtext("description","")
            osvdb = item.findtext("osvdbid","")
            sev_raw = item.get("severity","0")
            sev = int(sev_raw) if sev_raw.isdigit() else 0
            status = "FAIL" if sev >= 3 else "WARN" if sev >= 1 else "INFO"
            findings.append({
                "id": "WSTG-ATHN-01/06/08",
                "name": f"Nikto: {desc[:60]}",
                "status": status,
                "detail": f"{desc} (OSVDB-{osvdb})" if osvdb else desc,
                "remediation": ""
            })
    except Exception as e:
        findings.append({"id":"nikto","name":"nikto parse error",
                         "status":"WARN","detail":str(e),"remediation":""})
    return findings

def parse_sqlmap(report_dir):
    findings = []
    pattern = os.path.join(report_dir, "sqlmap", "**", "log")
    for logfile in glob.glob(pattern, recursive=True):
        with open(logfile) as f:
            content = f.read()
        if "is vulnerable" in content.lower():
            param = re.search(r"Parameter '(\S+)'", content)
            findings.append({
                "id": "WSTG-ATHN-04",
                "name": "sqlmap: SQL injection in login",
                "status": "FAIL",
                "detail": f"Vulnerable parameter: {param.group(1) if param else 'unknown'}",
                "remediation": "Use parameterised queries / prepared statements."
            })
        else:
            findings.append({
                "id": "WSTG-ATHN-04",
                "name": "sqlmap: no SQLi detected",
                "status": "PASS",
                "detail": "sqlmap did not find injectable parameters in the login form.",
                "remediation": ""
            })
    return findings

# ── HTML Report ────────────────────────────────────────────────
def build_report(all_findings, target, outfile):
    counts = {s: sum(1 for f in all_findings if f["status"]==s)
              for s in ("PASS","FAIL","WARN","INFO")}

    rows = ""
    for f in all_findings:
        color  = STATUS_COLOR.get(f["status"], "#888")
        rem    = (f"<br><small><em>Fix:</em> {html.escape(f.get('remediation',''))}</small>"
                  if f.get("remediation") else "")
        rows  += f"""
        <tr>
          <td><code>{html.escape(f['id'])}</code></td>
          <td>{html.escape(f['name'])}</td>
          <td style="color:{color};font-weight:bold">{f['status']}</td>
          <td>{html.escape(f['detail'])}{rem}</td>
        </tr>"""

    tool_legend = """
        <table class="tleg">
          <tr><th>Tool</th><th>WSTG tests</th><th>Docker image</th></tr>
          <tr><td>testssl.sh</td><td>ATHN-01 (TLS depth)</td><td>drwetter/testssl.sh</td></tr>
          <tr><td>Hydra</td><td>ATHN-02, ATHN-03</td><td>vanhauser/hydra</td></tr>
          <tr><td>sqlmap</td><td>ATHN-04</td><td>paoloo/sqlmap</td></tr>
          <tr><td>nikto</td><td>ATHN-01,03,06,08</td><td>frapsoft/nikto</td></tr>
          <tr><td>wstg_auth_tester.py</td><td>ATHN-01 to -10</td><td>(Python stdlib)</td></tr>
        </table>"""

    html_out = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>WSTG 4.4 – Final Aggregated Auth Report</title>
<style>
  body{{font-family:system-ui,sans-serif;margin:40px;background:#f7f9fc;color:#222}}
  h1,h2{{color:#2c3e50}}
  .summary{{display:flex;gap:16px;margin:20px 0;flex-wrap:wrap}}
  .badge{{padding:10px 20px;border-radius:8px;color:#fff;font-size:1.1em;font-weight:bold}}
  table{{width:100%;border-collapse:collapse;background:#fff;box-shadow:0 2px 8px #0001;margin-bottom:28px}}
  th{{background:#2c3e50;color:#fff;padding:9px;text-align:left}}
  td{{padding:8px 10px;border-bottom:1px solid #eee;vertical-align:top;font-size:.92em}}
  tr:hover{{background:#f0f4f8}}
  .tleg td,tleg th{{font-size:.85em}}
  .ts{{color:#888;font-size:.82em;margin-top:18px}}
</style>
</head>
<body>
<h1>🔐 WSTG 4.4 – Aggregated Authentication Test Report</h1>
<p><strong>Target:</strong> {html.escape(target)}<br>
<strong>Generated:</strong> {datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')}<br>
<strong>Total findings:</strong> {len(all_findings)}</p>

<div class="summary">
  <div class="badge" style="background:#e74c3c">❌ FAIL: {counts['FAIL']}</div>
  <div class="badge" style="background:#f39c12">⚠️ WARN: {counts['WARN']}</div>
  <div class="badge" style="background:#2ecc71">✅ PASS: {counts['PASS']}</div>
  <div class="badge" style="background:#3498db">ℹ️ INFO: {counts['INFO']}</div>
</div>

<h2>Findings</h2>
<table>
  <tr><th>Test ID</th><th>Check</th><th>Status</th><th>Detail / Remediation</th></tr>
  {rows}
</table>

<h2>Tools used</h2>
{tool_legend}

<p class="ts">Generated by aggregate_reports.py · Jenkins WSTG-AUTHN Pipeline · OWASP WSTG v4.2</p>
</body>
</html>"""

    with open(outfile, "w") as f:
        f.write(html_out)
    print(f"Final report → {outfile}  ({len(all_findings)} findings)")

# ── Main ───────────────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--report-dir", required=True)
    parser.add_argument("--target",     required=True)
    parser.add_argument("--output",     default="final_report.html")
    args = parser.parse_args()

    all_findings = []
    all_findings += parse_custom_json(args.report_dir)
    all_findings += parse_testssl_json(args.report_dir)
    all_findings += parse_hydra_txt(args.report_dir)
    all_findings += parse_nikto_xml(args.report_dir)
    all_findings += parse_sqlmap(args.report_dir)

    # Sort: FAIL first, then WARN, PASS, INFO
    order = {"FAIL":0,"WARN":1,"PASS":2,"INFO":3}
    all_findings.sort(key=lambda x: order.get(x["status"],4))

    build_report(all_findings, args.target, args.output)

    # Also write combined JSON
    json_out = args.output.replace(".html",".json")
    with open(json_out,"w") as f:
        json.dump(all_findings, f, indent=2)
    print(f"Combined JSON → {json_out}")

if __name__ == "__main__":
    main()
