# WSTG 4.4 Authentication Testing — Jenkins Automation

## Overview

This pipeline automates all 10 sub-tests under **OWASP WSTG Section 4.4 Authentication Testing**
using only open-source tools (no ZAP).

| Test  | Description                                       | Tool(s)                        |
|-------|---------------------------------------------------|--------------------------------|
| 4.4.1 | Credentials over Encrypted Channel                | sslscan, testssl.sh, curl      |
| 4.4.2 | Default Credentials                               | nuclei, (hydra optional)       |
| 4.4.3 | Weak Lock-Out Mechanism                           | Custom Python (requests)       |
| 4.4.4 | Bypassing Authentication Schema                   | nuclei, sqlmap, curl           |
| 4.4.5 | Vulnerable Remember Password                      | curl + cookie_checker.py       |
| 4.4.6 | Browser Cache Weaknesses                          | curl + nikto                   |
| 4.4.7 | Weak Password Policy                              | nuclei + password_policy_test  |
| 4.4.8 | Weak Security Question/Answer                     | nuclei, curl                   |
| 4.4.9 | Weak Password Change/Reset                        | nuclei + reset_enum_test.py    |
| 4.4.10| Weaker Auth in Alternative Channel                | nikto, nuclei, curl            |

---

## Prerequisites

### Jenkins Plugins Required
- Pipeline (default)
- HTML Publisher Plugin
- AnsiColor Plugin (optional, for colored console)

### System Tools on Jenkins Agent

```bash
# Debian/Ubuntu
sudo apt-get update
sudo apt-get install -y sslscan nikto sqlmap curl python3 python3-pip hydra

# testssl.sh
git clone --depth 1 https://github.com/drwetter/testssl.sh.git /opt/testssl
ln -s /opt/testssl/testssl.sh /usr/local/bin/testssl.sh

# nuclei
wget https://github.com/projectdiscovery/nuclei/releases/latest/download/nuclei_linux_amd64.zip
unzip nuclei_linux_amd64.zip -d /usr/local/bin/
nuclei -update-templates  # download latest templates

# Python dependencies
pip3 install requests urllib3
```

### Wordlists (for Hydra)
```bash
# Install SecLists
git clone --depth 1 https://github.com/danielmiessler/SecLists.git /opt/seclists
ln -s /opt/seclists/Passwords/Leaked-Databases/rockyou.txt /opt/wordlists/rockyou.txt
ln -s /opt/seclists/Usernames/top-usernames-shortlist.txt /opt/wordlists/usernames.txt
```

---

## Jenkins Setup

### 1. Create a Pipeline Job
1. New Item → **Pipeline**
2. Pipeline Definition → **Pipeline script from SCM**
3. Point to this repository

### 2. Required Pipeline Permissions (if using Groovy sandbox)
```groovy
// Allow HTML Publisher in Groovy sandbox:
// Manage Jenkins → In-process Script Approval
```

### 3. Configure Parameters
The pipeline accepts these parameters (set defaults per environment):

| Parameter        | Description                              | Default                          |
|------------------|------------------------------------------|----------------------------------|
| TARGET_URL       | Full base URL                            | https://target-app.example.com   |
| TARGET_HOST      | Hostname only                            | target-app.example.com           |
| TARGET_PORT      | Port                                     | 443                              |
| LOGIN_URL        | Login endpoint path                      | /login                           |
| LOGIN_USER_FIELD | Login form username field name           | username                         |
| LOGIN_PASS_FIELD | Login form password field name           | password                         |
| VALID_USER       | Known valid username                     | admin                            |
| RUN_HYDRA        | Enable Hydra brute-force (boolean)       | false                            |

---

## Directory Structure

```
.
├── Jenkinsfile
├── README.md
└── scripts/
    ├── lockout_test.py          # 4.4.3 — lockout detection
    ├── cookie_checker.py        # 4.4.5 — cookie security attributes
    ├── cache_checker.py         # 4.4.6 — cache-control header checks
    ├── password_policy_test.py  # 4.4.7 — weak password testing
    ├── reset_enum_test.py       # 4.4.9 — reset endpoint enumeration
    └── generate_report.py       # HTML report consolidation
```

---

## Output / Reports

After each run, Jenkins archives:
- `reports/summary.txt` — plain-text pass/fail summary
- `reports/sslscan/`    — TLS/SSL scan results
- `reports/nuclei/`     — nuclei findings per test
- `reports/nikto/`      — nikto HTML reports
- `reports/sqlmap/`     — sqlmap scan output
- `reports/curl/`       — raw HTTP headers
- `reports/hydra/`      — brute-force results (if enabled)
- `reports/wstg_4_4_report.html` — **consolidated HTML report** (published via HTML Publisher)

---

## Important Notes

> **This pipeline is for authorised security testing only.**  
> Running it against systems without written permission is illegal.

- The Hydra stage is **disabled by default**. Enable it only for authorised engagements.
- sqlmap uses `--level=3 --risk=2` to balance coverage vs. noise; adjust as needed.
- nuclei templates are fetched from the official repository — keep them updated with `nuclei -update-templates`.
- testssl.sh is run in non-interactive mode; redirect output to a file for archiving.

---

## Extending the Pipeline

To add custom checks, drop a Python script in `scripts/` and call it from the relevant
stage in the `Jenkinsfile`. All custom scripts follow this interface:

```bash
python3 scripts/my_check.py \
    --url "$TARGET_URL" \
    --output "$REPORT_DIR/my_check.json"
```

The `generate_report.py` script can be extended to include the new JSON output.
