#!/usr/bin/env python3
"""
WSTG 4.4 Authentication Testing Automation Toolkit
Covers all 10 sub-tests: WSTG-ATHN-01 through WSTG-ATHN-10
Usage: python3 wstg_auth_tester.py --target https://example.com --report report.html
"""

import argparse
import json
import os
import re
import ssl
import socket
import time
import urllib.request
import urllib.parse
import urllib.error
import http.cookiejar
import html
from datetime import datetime
from urllib.parse import urlparse, urljoin

# ─── Color helpers ────────────────────────────────────────────────────────────
R = "\033[91m"; G = "\033[92m"; Y = "\033[93m"; B = "\033[94m"; NC = "\033[0m"
def ok(msg):   print(f"  {G}[PASS]{NC} {msg}")
def fail(msg): print(f"  {R}[FAIL]{NC} {msg}")
def warn(msg): print(f"  {Y}[WARN]{NC} {msg}")
def info(msg): print(f"  {B}[INFO]{NC} {msg}")
def hdr(title): print(f"\n{'='*60}\n{B}{title}{NC}\n{'='*60}")

# ─── Results store ─────────────────────────────────────────────────────────────
results = []

def record(test_id, test_name, status, detail, remediation=""):
    results.append({
        "id": test_id,
        "name": test_name,
        "status": status,       # PASS / FAIL / WARN / INFO
        "detail": detail,
        "remediation": remediation,
        "ts": datetime.utcnow().isoformat()
    })

# ─── HTTP helper ──────────────────────────────────────────────────────────────
CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE

def fetch(url, method="GET", data=None, headers=None, follow=True, timeout=10):
    hdrs = {"User-Agent": "WSTG-AuthTester/1.0", "Accept": "*/*"}
    if headers:
        hdrs.update(headers)
    body = urllib.parse.urlencode(data).encode() if data else None
    if body:
        hdrs["Content-Type"] = "application/x-www-form-urlencoded"
    req = urllib.request.Request(url, data=body, headers=hdrs, method=method)
    try:
        resp = urllib.request.urlopen(req, timeout=timeout, context=CTX)
        return resp.status, dict(resp.headers), resp.read().decode("utf-8","replace"), resp.url
    except urllib.error.HTTPError as e:
        try:
            return e.code, dict(e.headers), e.read().decode("utf-8","replace"), url
        except:
            return e.code, {}, "", url
    except Exception as e:
        return 0, {}, str(e), url

def http_url(url):
    return url.replace("https://", "http://", 1)

def get_headers_lc(h):
    return {k.lower(): v for k, v in h.items()}

# ══════════════════════════════════════════════════════════════════════════════
# 4.4.1  WSTG-ATHN-01 – Credentials over Encrypted Channel
# ══════════════════════════════════════════════════════════════════════════════
def test_athn_01(target, login_path="/login"):
    hdr("WSTG-ATHN-01 · Credentials over Encrypted Channel")
    base   = target.rstrip("/")
    parsed = urlparse(base)

    if parsed.scheme != "https":
        fail("Target is HTTP – credentials are transmitted in plaintext")
        record("WSTG-ATHN-01","Credentials over Encrypted Channel","FAIL",
               f"Target uses HTTP: {base}",
               "Enforce HTTPS site-wide and redirect all HTTP traffic to HTTPS.")
        return

    ok("Base URL uses HTTPS")

    http_base = http_url(base)
    status, hdrs_, _, final = fetch(http_base + login_path, follow=True, timeout=6)
    hl = get_headers_lc(hdrs_)
    if final.startswith("https://"):
        ok(f"HTTP login page redirects → HTTPS (final: {final})")
        record("WSTG-ATHN-01","Credentials over Encrypted Channel","PASS",
               "HTTP login page correctly redirects to HTTPS.")
    else:
        fail(f"HTTP login page did NOT redirect to HTTPS (status={status}, final={final})")
        record("WSTG-ATHN-01","Credentials over Encrypted Channel","FAIL",
               f"Login page reachable over HTTP: {http_base+login_path}",
               "Configure server to 301-redirect all HTTP requests to HTTPS.")

    status2, hdrs2, _, _ = fetch(base, timeout=6)
    hl2 = get_headers_lc(hdrs2)
    hsts = hl2.get("strict-transport-security","")
    if hsts:
        ok(f"HSTS header present: {hsts}")
        record("WSTG-ATHN-01","HSTS Header","PASS", f"HSTS: {hsts}")
    else:
        warn("HSTS header missing – browser may allow HTTP downgrade")
        record("WSTG-ATHN-01","HSTS Header","WARN",
               "Strict-Transport-Security header not found.",
               "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload")

    raw_cookies = hdrs2.get("Set-Cookie","") or hl2.get("set-cookie","")
    if raw_cookies:
        if "Secure" in raw_cookies or "secure" in raw_cookies:
            ok("Session cookie has Secure flag")
            record("WSTG-ATHN-01","Cookie Secure Flag","PASS","Secure flag found on cookie.")
        else:
            fail("Session cookie is MISSING the Secure flag")
            record("WSTG-ATHN-01","Cookie Secure Flag","FAIL",
                   f"Cookie: {raw_cookies}",
                   "Add the Secure attribute to all session cookies.")
    else:
        info("No Set-Cookie header observed on initial request.")
        record("WSTG-ATHN-01","Cookie Secure Flag","INFO","No Set-Cookie header observed.")


# ══════════════════════════════════════════════════════════════════════════════
# 4.4.2  WSTG-ATHN-02 – Default Credentials
# ══════════════════════════════════════════════════════════════════════════════

# ─── Comprehensive default-credential dictionary ───────────────────────────
# Sourced from: SecLists, CIRT.net, Rapid7, CVE advisories, common web apps.
# Covers: routers, CMS, frameworks, databases, cloud panels, CI/CD, IoT.

_USERNAMES = [
    "admin", "administrator", "root", "user", "guest", "test", "demo",
    "support", "operator", "manager", "superuser", "sysadmin", "webadmin",
    "tomcat", "jenkins", "gitlab", "postgres", "mysql", "oracle", "sa",
    "pi", "ubuntu", "ec2-user", "vagrant", "deploy", "service", "app",
    "nagios", "zabbix", "grafana", "elastic", "kibana", "sonar", "nexus",
    "jira", "confluence", "bitbucket", "wp-admin", "wordpress", "drupal",
]

_PASSWORDS = [
    # Blank / trivial
    "", "password", "Password", "PASSWORD",
    # Numeric sequences
    "123456", "1234567", "12345678", "123456789", "1234567890",
    "0000", "000000", "1111", "111111", "1234", "12345",
    "654321", "987654321",
    # Common words
    "admin", "administrator", "root", "guest", "test", "demo",
    "user", "login", "pass", "passwd", "pass123", "password1",
    "password123", "Password1", "Password1!", "P@ssw0rd", "P@ssword",
    "letmein", "letmein1", "welcome", "welcome1", "Welcome1",
    "changeme", "change_me", "changeit", "secret", "secret123",
    "master", "master123", "default", "Default1",
    # Keyboard walks
    "qwerty", "qwerty123", "qwertyuiop", "asdfgh", "asdfghjkl",
    "zxcvbn", "1q2w3e", "1q2w3e4r", "1q2w3e4r5t",
    # Year patterns
    "2020", "2021", "2022", "2023", "2024", "2025",
    "admin2023", "admin2024", "Admin2024!", "Password2024",
    # App / service defaults
    "tomcat", "s3cur1ty", "manager", "jenkins", "gitlab",
    "postgres", "mysql", "oracle", "mssql",
    "raspberry", "toor", "alpine", "vagrant", "packer",
    "sonarqube", "passw0rd", "Passw0rd", "Passw0rd!",
    # Cisco / networking
    "cisco", "cisco123", "Cisco", "router", "switch",
    # IoT / embedded defaults
    "1234admin", "admin1234", "Admin123", "Admin@123", "admin@123",
    "support", "support123", "service", "guest123", "test123",
    "system", "system123", "pass@123", "Pa$$w0rd", "abc123",
    "abc@123", "aaa", "111", "000",
    # Single chars / super-short
    "a", "1", "x", "z",
]

# Explicit high-value named pairs (app-specific defaults, CVE defaults, etc.)
_NAMED_PAIRS = [
    # Generic
    ("admin",           "admin"),
    ("admin",           ""),
    ("administrator",   "administrator"),
    ("administrator",   "password"),
    ("root",            "root"),
    ("root",            "toor"),
    ("root",            "alpine"),          # Alpine Linux
    ("root",            "raspberry"),       # Raspberry Pi older images
    ("pi",              "raspberry"),       # Raspberry Pi
    ("ubuntu",          "ubuntu"),
    ("vagrant",         "vagrant"),
    ("ec2-user",        ""),
    # Web frameworks / servers
    ("tomcat",          "tomcat"),
    ("tomcat",          "s3cur1ty"),
    ("tomcat",          "password"),
    ("manager",         "manager"),
    # CI/CD
    ("jenkins",         "jenkins"),
    ("jenkins",         "password"),
    ("gitlab",          "gitlab"),
    ("gitea",           "gitea"),
    ("sonar",           "sonar"),
    ("sonarqube",       "admin"),
    ("nexus",           "nexus123"),
    # Monitoring
    ("nagios",          "nagios"),
    ("zabbix",          "zabbix"),
    ("grafana",         "admin"),
    ("admin",           "grafana"),
    # Databases
    ("sa",              ""),                # MSSQL blank SA
    ("sa",              "sa"),
    ("postgres",        "postgres"),
    ("postgres",        ""),
    ("mysql",           "mysql"),
    ("oracle",          "oracle"),
    ("oracle",          "change_on_install"),
    # CMS
    ("admin",           "admin123"),
    ("wordpress",       "wordpress"),
    ("drupal",          "drupal"),
    ("joomla",          "joomla"),
    ("wp-admin",        "wp-admin"),
    # Network / IoT
    ("admin",           "1234"),
    ("admin",           "12345"),
    ("admin",           "123456"),
    ("admin",           "cisco"),
    ("cisco",           "cisco"),
    ("admin",           "router"),
    ("user",            "user"),
    ("guest",           "guest"),
    ("guest",           ""),
    # Cloud / hosting panels
    ("cpanel",          "cpanel"),
    ("plesk",           "plesk"),
    # Search / data
    ("elastic",         ""),
    ("elastic",         "elastic"),
    ("kibana",          "kibana"),
]

def _build_default_creds():
    """Build full credential matrix: named pairs + cross-product of lists."""
    seen  = set()
    creds = []

    def add(u, p):
        key = (u.lower(), p.lower())
        if key not in seen:
            seen.add(key)
            creds.append((u, p))

    # 1. Named high-value pairs first (highest signal, checked early)
    for u, p in _NAMED_PAIRS:
        add(u, p)

    # 2. Every username × every password
    for u in _USERNAMES:
        for p in _PASSWORDS:
            add(u, p)
        # username == password  (e.g. postgres/postgres)
        add(u, u)
        # username + common suffixes
        for suffix in ["123", "1234", "@123", "!123", "!", "1"]:
            add(u, u + suffix)
            add(u, u.capitalize() + suffix)

    return creds

DEFAULT_CREDS = _build_default_creds()


def test_athn_02(target, login_path="/login", user_field="username", pass_field="password",
                 delay=0.3):
    hdr("WSTG-ATHN-02 · Default Credentials")
    base  = target.rstrip("/")
    url   = base + login_path
    found = []
    total = len(DEFAULT_CREDS)
    info(f"Dictionary size: {total} credential pairs")

    for i, (user, pwd) in enumerate(DEFAULT_CREDS, 1):
        # Progress ticker every 50 attempts
        if i % 50 == 0 or i == 1:
            print(f"  {B}[....]{NC} Progress: {i}/{total}  found so far: {len(found)}", end="\r")

        status, hdrs_, body, final = fetch(url, method="POST",
                                           data={user_field: user, pass_field: pwd})
        redirected = final != url and "login" not in final.lower()
        has_error  = any(k in body.lower() for k in
                         ["invalid","incorrect","failed","error","wrong","denied",
                          "locked","blocked","captcha"])

        # Early-stop on lockout / CAPTCHA
        if any(k in body.lower() for k in ["locked","too many","blocked","captcha","suspended"]):
            warn(f"\nLockout/CAPTCHA detected at attempt {i} – stopping credential spray")
            record("WSTG-ATHN-02","Default Credentials – Lockout","WARN",
                   f"Target triggered lockout/CAPTCHA after {i} attempts.",
                   "Lockout is working; also rotate any credentials found before this point.")
            break

        if status in (200, 302, 303) and (redirected or not has_error):
            fail(f"\nDefault credential ACCEPTED: {user} / {pwd}  (status={status})")
            found.append(f"{user}:{pwd}")

        time.sleep(delay)

    print()  # newline after progress line
    info(f"Tested {min(i, total)}/{total} pairs")

    if found:
        record("WSTG-ATHN-02","Default Credentials","FAIL",
               f"Accepted credentials: {', '.join(found)}",
               "Remove/disable all default credentials before deployment.")
    else:
        ok("No default credentials accepted from full dictionary")
        record("WSTG-ATHN-02","Default Credentials","PASS",
               f"None of the {total} tested credential pairs were accepted.")


# ══════════════════════════════════════════════════════════════════════════════
# 4.4.3  WSTG-ATHN-03 – Weak Lock-Out Mechanism
# ══════════════════════════════════════════════════════════════════════════════
def test_athn_03(target, login_path="/login", user_field="username", pass_field="password",
                 test_user="admin", attempts=10):
    hdr("WSTG-ATHN-03 · Weak Lock-Out Mechanism")
    base = target.rstrip("/")
    url  = base + login_path
    locked = False

    for i in range(1, attempts + 1):
        status, hdrs_, body, final = fetch(url, method="POST",
                                           data={user_field: test_user,
                                                 pass_field: f"WrongPass#{i}"})
        body_l = body.lower()
        if any(k in body_l for k in ["locked","too many","blocked","captcha","suspended"]):
            ok(f"Account locked/CAPTCHA triggered after {i} attempts")
            record("WSTG-ATHN-03","Lock-Out Mechanism","PASS",
                   f"Lock-out triggered after {i} failed attempts.")
            locked = True
            break
        info(f"Attempt {i}: status={status}")
        time.sleep(0.2)

    if not locked:
        fail(f"No lock-out detected after {attempts} failed attempts")
        record("WSTG-ATHN-03","Lock-Out Mechanism","FAIL",
               f"Account was NOT locked after {attempts} consecutive failures.",
               "Implement account lock-out (e.g. after 5 failures) or progressive CAPTCHA.")


# ══════════════════════════════════════════════════════════════════════════════
# 4.4.4  WSTG-ATHN-04 – Bypassing Authentication Schema
# ══════════════════════════════════════════════════════════════════════════════
AUTH_BYPASS_PAYLOADS = [
    ("' OR '1'='1", "' OR '1'='1"),
    ("admin'--",    "anything"),
    ("admin'#",     "anything"),
    (" ' OR 1=1--", "x"),
]

def test_athn_04(target, login_path="/login", protected_path="/dashboard",
                 user_field="username", pass_field="password"):
    hdr("WSTG-ATHN-04 · Bypassing Authentication Schema")
    base = target.rstrip("/")

    status, _, body, final = fetch(base + protected_path)
    if status == 200 and "login" not in final.lower():
        fail(f"Direct access to {protected_path} returned 200 without auth!")
        record("WSTG-ATHN-04","Forced Browsing","FAIL",
               f"Unauthenticated GET {base+protected_path} → HTTP {status}",
               "Enforce server-side authentication checks on every protected route.")
    else:
        ok(f"Protected resource {protected_path} requires authentication (status={status})")
        record("WSTG-ATHN-04","Forced Browsing","PASS",
               f"GET {base+protected_path} → HTTP {status} (access denied)")

    url = base + login_path
    for user_pl, pass_pl in AUTH_BYPASS_PAYLOADS:
        status, _, body, final = fetch(url, method="POST",
                                       data={user_field: user_pl, pass_field: pass_pl})
        has_error = any(k in body.lower() for k in
                        ["invalid","error","failed","incorrect","denied","wrong"])
        redirected = "login" not in final.lower() and final != url
        if (status == 200 and not has_error) or redirected:
            fail(f"SQLi bypass possible with: user='{user_pl}'")
            record("WSTG-ATHN-04","SQL Injection Bypass","FAIL",
                   f"Payload '{user_pl}' may have bypassed login.",
                   "Use parameterised queries / prepared statements. Never interpolate user input into SQL.")
        else:
            ok(f"SQLi payload rejected: {user_pl[:30]}")
        time.sleep(0.2)


# ══════════════════════════════════════════════════════════════════════════════
# 4.4.5  WSTG-ATHN-05 – Vulnerable Remember Password
# ══════════════════════════════════════════════════════════════════════════════
def test_athn_05(target, login_path="/login", user_field="username",
                 pass_field="password", remember_field="remember",
                 test_user="testuser", test_pass="testpass"):
    hdr("WSTG-ATHN-05 · Vulnerable Remember Password")
    base = target.rstrip("/")
    url  = base + login_path

    status, hdrs_, body, _ = fetch(url, method="POST",
        data={user_field: test_user, pass_field: test_pass, remember_field: "1"})
    hl = get_headers_lc(hdrs_)
    cookie_hdr = hdrs_.get("Set-Cookie","") or hl.get("set-cookie","")

    if cookie_hdr:
        import base64
        cookie_vals = re.findall(r'=([A-Za-z0-9+/=]{20,})', cookie_hdr)
        for cv in cookie_vals:
            try:
                decoded = base64.b64decode(cv).decode("utf-8","replace")
                if test_user in decoded or test_pass in decoded:
                    fail(f"Cookie contains base64-encoded credentials: {decoded[:80]}")
                    record("WSTG-ATHN-05","Remember-Me Cookie","FAIL",
                           f"Credentials found in cookie (base64): {decoded[:80]}",
                           f"Store only a secure, random, server-side token in the remember-me cookie. Do not encode credentials in cookies for {target}.")
                    return
            except:
                pass
        ok("Remember-me cookie does not appear to contain plaintext credentials")
        record("WSTG-ATHN-05","Remember-Me Cookie","PASS",
               "No plaintext credentials detected in cookie values.")
    else:
        info("No Set-Cookie header observed; unable to inspect remember-me token")
        record("WSTG-ATHN-05","Remember-Me Cookie","INFO",
               "No Set-Cookie header in response – manual verification needed.")

    if 'autocomplete="off"' in body.lower() or "autocomplete='off'" in body.lower():
        ok("Login form has autocomplete=off")
        record("WSTG-ATHN-05","Autocomplete","PASS","autocomplete=off found on login form.")
    else:
        warn("Login form may be missing autocomplete=off on password field")
        record("WSTG-ATHN-05","Autocomplete","WARN",
               "autocomplete attribute not found on login form.",
               "Add autocomplete=\"off\" (or \"new-password\") to password input fields.")


# ══════════════════════════════════════════════════════════════════════════════
# 4.4.6  WSTG-ATHN-06 – Browser Cache Weaknesses
# ══════════════════════════════════════════════════════════════════════════════
SENSITIVE_PATHS = ["/login", "/profile", "/account", "/dashboard", "/admin"]

def test_athn_06(target):
    hdr("WSTG-ATHN-06 · Browser Cache Weaknesses")
    base = target.rstrip("/")

    for path in SENSITIVE_PATHS:
        status, hdrs_, _, _ = fetch(base + path)
        hl = get_headers_lc(hdrs_)
        cc = hl.get("cache-control","").lower()
        pragma = hl.get("pragma","").lower()

        no_store   = "no-store"        in cc
        no_cache   = "no-cache"        in cc
        must_reval = "must-revalidate" in cc

        if no_store and (no_cache or must_reval):
            ok(f"{path} → Cache-Control: {cc}")
            record("WSTG-ATHN-06",f"Cache-Control {path}","PASS", f"Cache-Control: {cc}")
        elif status == 404:
            info(f"{path} → 404, skipping")
        else:
            fail(f"{path} → weak caching: Cache-Control='{cc}' Pragma='{pragma}'")
            record("WSTG-ATHN-06",f"Cache-Control {path}","FAIL",
                   f"Path {path}: Cache-Control='{cc}', Pragma='{pragma}'",
                   "Set 'Cache-Control: no-store, no-cache, must-revalidate' on all auth pages.")


# ══════════════════════════════════════════════════════════════════════════════
# 4.4.7  WSTG-ATHN-07 – Weak Password Policy
# ══════════════════════════════════════════════════════════════════════════════
WEAK_PASSWORDS = [
    # Super-short (under common policy minimums)
    "a", "1", "ab", "12", "abc", "123", "pass", "test",
    # Purely numeric sequences
    "0000", "1111", "1234", "9999", "00000", "11111", "12345",
    "123456", "654321", "111111", "000000", "999999",
    "1234567", "7654321", "12345678", "87654321",
    "123456789", "987654321", "1234567890",
    # Common dictionary words – no complexity
    "password", "Password", "PASSWORD",
    "qwerty", "QWERTY", "letmein", "welcome",
    "monkey", "dragon", "master", "sunshine",
    "princess", "football", "baseball", "soccer",
    "iloveyou", "trustno1", "shadow", "superman",
    "batman", "login", "admin", "root", "guest",
    # Dictionary word + trivial numeric suffix
    "password1", "password12", "password123",
    "Password1", "Password12", "Password123",
    "welcome1",  "Welcome1",   "letmein1",
    "abc123",    "abc1234",    "abc12345",
    "pass123",   "pass1234",
    "test123",   "test1234",
    "user123",   "admin123",
    # Keyboard walks
    "qwerty123", "qwertyuiop",
    "asdfgh",    "asdfghjkl",
    "zxcvbn",    "zxcvbnm",
    "1q2w3e",    "1q2w3e4r",
    "q1w2e3",    "q1w2e3r4",
    # Repeated / patterned characters
    "aaaaaa",  "aaaaaa1", "aaabbb",
    "abcabc",  "abcdef",  "abcdef1",
    "123abc",  "123qwe",
    # Year-appended (very common user behaviour)
    "pass2020", "pass2021", "pass2022", "pass2023", "pass2024",
    "admin2023", "admin2024",
]

def test_athn_07(target, register_path="/register",
                 user_field="username", pass_field="password"):
    hdr("WSTG-ATHN-07 · Weak Password Policy")
    base = target.rstrip("/")
    url  = base + register_path
    accepted = []

    for pwd in WEAK_PASSWORDS:
        status, _, body, _ = fetch(url, method="POST",
            data={user_field: f"testuser_{int(time.time())}", pass_field: pwd})
        has_error = any(k in body.lower() for k in
                        ["weak","invalid","minimum","requirement","must","length"])
        if not has_error and status in (200, 201, 302, 303):
            fail(f"Weak password accepted: '{pwd}'")
            accepted.append(pwd)
        else:
            ok(f"Weak password rejected: '{pwd}'")
        time.sleep(0.3)

    if accepted:
        record("WSTG-ATHN-07","Weak Password Policy","FAIL",
               f"Accepted weak passwords: {accepted}",
               "Enforce minimum 8 chars, mixed case, digit, and special character requirements.")
    else:
        record("WSTG-ATHN-07","Weak Password Policy","PASS",
               "All tested weak passwords were rejected.")


# ══════════════════════════════════════════════════════════════════════════════
# 4.4.8  WSTG-ATHN-08 – Weak Security Question/Answer
# ══════════════════════════════════════════════════════════════════════════════
def test_athn_08(target, forgot_path="/forgot-password"):
    hdr("WSTG-ATHN-08 · Weak Security Question/Answer")
    base = target.rstrip("/")
    status, _, body, _ = fetch(base + forgot_path)
    body_l = body.lower()

    weak_questions = [
        "mother", "maiden", "pet", "school", "city", "born",
        "favorite", "colour", "color", "street", "teacher"
    ]
    found_weak = [q for q in weak_questions if q in body_l]

    if found_weak:
        fail(f"Weak security questions detected: {found_weak}")
        record("WSTG-ATHN-08","Weak Security Questions","FAIL",
               f"Weak question keywords found: {found_weak}",
               "Replace knowledge-based security questions with email/SMS OTP-based recovery.")
    elif status == 404:
        info(f"Forgot-password page not found at {forgot_path}")
        record("WSTG-ATHN-08","Weak Security Questions","INFO",
               f"Page not found: {base+forgot_path}")
    else:
        ok("No obviously weak security question keywords detected")
        record("WSTG-ATHN-08","Weak Security Questions","PASS",
               "No weak question keywords found. Manual review still recommended.")


# ══════════════════════════════════════════════════════════════════════════════
# 4.4.9  WSTG-ATHN-09 – Weak Password Change/Reset
# ══════════════════════════════════════════════════════════════════════════════
def test_athn_09(target, reset_path="/reset-password", change_path="/change-password", test_email="test@example.com"):
    hdr("WSTG-ATHN-09 · Weak Password Change / Reset")
    base = target.rstrip("/")

    for attempt in range(2):
        status, hdrs_, body, _ = fetch(base + reset_path, method="POST",
                                       data={"email": test_email})
        tokens = re.findall(r'token[=:]([A-Za-z0-9+/=]{8,})', body)
        if tokens:
            warn(f"Reset token exposed in response body: {tokens[0][:40]}")
            record("WSTG-ATHN-09","Reset Token Exposure","WARN",
                   f"Token found in response: {tokens[0][:40]}",
                   "Never return reset tokens in HTTP responses; send only via out-of-band channel (email).")
        time.sleep(1)

    status, _, body, _ = fetch(base + change_path)
    body_l = body.lower()
    if "current password" in body_l or "old password" in body_l:
        ok("Password change form asks for current password")
        record("WSTG-ATHN-09","Current Password on Change","PASS",
               "Change-password form requires current password.")
    elif status == 404:
        info(f"Change-password page not found at {change_path}")
        record("WSTG-ATHN-09","Current Password on Change","INFO",
               f"{base+change_path} returned 404.")
    else:
        warn("Change-password form may not require current password (manual verify)")
        record("WSTG-ATHN-09","Current Password on Change","WARN",
               "Could not confirm current-password requirement.",
               "Always require current password before allowing a change.")


# ══════════════════════════════════════════════════════════════════════════════
# 4.4.10 WSTG-ATHN-10 – Weaker Auth in Alternative Channel
# ══════════════════════════════════════════════════════════════════════════════
ALT_PATHS = ["/api/login", "/api/v1/auth", "/mobile/login",
             "/m/login", "/app/login", "/auth/login"]

def test_athn_10(target):
    hdr("WSTG-ATHN-10 · Weaker Auth in Alternative Channel")
    base = target.rstrip("/")
    found_alt = []

    for path in ALT_PATHS:
        status, hdrs_, body, _ = fetch(base + path)
        hl = get_headers_lc(hdrs_)
        if status not in (404, 0):
            info(f"Alternative auth endpoint found: {path} (HTTP {status})")
            found_alt.append(path)
            if not hl.get("strict-transport-security",""):
                warn(f"  → HSTS missing on {path}")
            if not hl.get("cache-control",""):
                warn(f"  → Cache-Control missing on {path}")

    if found_alt:
        record("WSTG-ATHN-10","Alternative Auth Channels","WARN",
               f"Alternative auth endpoints found: {found_alt}",
               "Ensure identical security controls (HTTPS, lockout, logging) on all auth endpoints.")
    else:
        ok("No common alternative auth endpoints discovered")
        record("WSTG-ATHN-10","Alternative Auth Channels","PASS",
               "No alternative login endpoints found at common paths.")


# ══════════════════════════════════════════════════════════════════════════════
# HTML Report Generator
# ══════════════════════════════════════════════════════════════════════════════
STATUS_COLOR = {"PASS":"#2ecc71","FAIL":"#e74c3c","WARN":"#f39c12","INFO":"#3498db"}

def generate_report(target, outfile="wstg_auth_report.html"):
    counts = {s: sum(1 for r in results if r["status"]==s)
              for s in ("PASS","FAIL","WARN","INFO")}
    rows = ""
    for r in results:
        color = STATUS_COLOR.get(r["status"],"#888")
        rem = f"<br><small><em>Remediation:</em> {html.escape(r['remediation'])}</small>" if r["remediation"] else ""
        rows += f"""
        <tr>
          <td><code>{html.escape(r['id'])}</code></td>
          <td>{html.escape(r['name'])}</td>
          <td style="color:{color};font-weight:bold">{r['status']}</td>
          <td>{html.escape(r['detail'])}{rem}</td>
        </tr>"""

    html_out = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>WSTG 4.4 Authentication Test Report</title>
<style>
  body{{font-family:system-ui,sans-serif;margin:40px;background:#f7f9fc;color:#222}}
  h1{{color:#2c3e50}}
  .summary{{display:flex;gap:20px;margin:20px 0}}
  .badge{{padding:12px 24px;border-radius:8px;color:#fff;font-size:1.2em;font-weight:bold}}
  table{{width:100%;border-collapse:collapse;background:#fff;box-shadow:0 2px 8px #0001}}
  th{{background:#2c3e50;color:#fff;padding:10px;text-align:left}}
  td{{padding:9px 10px;border-bottom:1px solid #eee;vertical-align:top}}
  tr:hover{{background:#f0f4f8}}
  .ts{{color:#888;font-size:.85em}}
</style>
</head>
<body>
<h1>🔐 WSTG 4.4 – Authentication Testing Report</h1>
<p><strong>Target:</strong> {html.escape(target)}<br>
<strong>Generated:</strong> {datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')}</p>
<div class="summary">
  <div class="badge" style="background:#e74c3c">❌ FAIL: {counts['FAIL']}</div>
  <div class="badge" style="background:#f39c12">⚠️ WARN: {counts['WARN']}</div>
  <div class="badge" style="background:#2ecc71">✅ PASS: {counts['PASS']}</div>
  <div class="badge" style="background:#3498db">ℹ️ INFO: {counts['INFO']}</div>
</div>
<table>
  <tr><th>Test ID</th><th>Check</th><th>Status</th><th>Detail / Remediation</th></tr>
  {rows}
</table>
<p class="ts">Generated by wstg_auth_tester.py · OWASP WSTG v4.2 · Tests: WSTG-ATHN-01 to WSTG-ATHN-10</p>
</body>
</html>"""

    with open(outfile, "w") as f:
        f.write(html_out)
    print(f"\n{G}Report saved → {outfile}{NC}")


# ══════════════════════════════════════════════════════════════════════════════
# Main
# ══════════════════════════════════════════════════════════════════════════════
def main():
    parser = argparse.ArgumentParser(
        description="WSTG 4.4 Authentication Testing Automation (WSTG-ATHN-01 to -10)")
    parser.add_argument("--target",     required=True,             help="Base URL, e.g. https://example.com")
    parser.add_argument("--login",      default="/login",          help="Login path")
    parser.add_argument("--register",   default="/register",       help="Registration path")
    parser.add_argument("--dashboard",  default="/dashboard",      help="Protected page path")
    parser.add_argument("--forgot",     default="/forgot-password",help="Forgot password path")
    parser.add_argument("--reset",      default="/reset-password", help="Reset password path")
    parser.add_argument("--change",     default="/change-password",help="Change password path")
    parser.add_argument("--user-field", default="username",        help="Username field name")
    parser.add_argument("--pass-field", default="password",        help="Password field name")
    parser.add_argument("--test-user",  default="admin",           help="Username for lockout test")
    parser.add_argument("--test-pass",  default="testpass",        help="Password used in remember-me / cookie tests (default: testpass)")
    parser.add_argument("--test-email", default="test@example.com", help="Email used in password-reset probe (default: test@example.com)")
    parser.add_argument("--attempts",   default=10, type=int,      help="Lockout test attempts")
    parser.add_argument("--delay",      default=0.3, type=float,   help="Seconds between credential attempts (default 0.3)")
    parser.add_argument("--report",     default="wstg_auth_report.html", help="Output report file")
    parser.add_argument("--tests",      default="all",
        help="Comma-separated test IDs to run, e.g. 01,03,04 (default: all)")
    args = parser.parse_args()

    enabled = set(args.tests.split(",")) if args.tests != "all" else set(map(str,range(1,11)))
    enabled = {t.zfill(2) for t in enabled}

    print(f"\n{B}WSTG 4.4 Authentication Testing Toolkit{NC}")
    print(f"Target  : {args.target}")
    print(f"Tests   : {', '.join(sorted(enabled)) if args.tests!='all' else 'all (01-10)'}")
    print(f"Dict    : {len(DEFAULT_CREDS)} credential pairs · {len(WEAK_PASSWORDS)} weak passwords")
    print(f"Started : {datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')}\n")

    T = args.target
    if "01" in enabled: test_athn_01(T, args.login)
    if "02" in enabled: test_athn_02(T, args.login, args.user_field, args.pass_field, args.delay)
    if "03" in enabled: test_athn_03(T, args.login, args.user_field, args.pass_field, args.test_user, args.attempts)
    if "04" in enabled: test_athn_04(T, args.login, args.dashboard, args.user_field, args.pass_field)
    if "05" in enabled: test_athn_05(T, args.login, args.user_field, args.pass_field, test_user=args.test_user, test_pass=args.test_pass)
    if "06" in enabled: test_athn_06(T)
    if "07" in enabled: test_athn_07(T, args.register, args.user_field, args.pass_field)
    if "08" in enabled: test_athn_08(T, args.forgot)
    if "09" in enabled: test_athn_09(T, args.reset, args.change, test_email=args.test_email)
    if "10" in enabled: test_athn_10(T)

    generate_report(T, args.report)

    json_out = args.report.replace(".html",".json")
    with open(json_out,"w") as f:
        json.dump(results, f, indent=2)
    print(f"{G}JSON  saved → {json_out}{NC}\n")

    fails = sum(1 for r in results if r["status"]=="FAIL")
    print(f"\nSummary: {R}{fails} FAIL{NC} | "
          f"{Y}{sum(1 for r in results if r['status']=='WARN')} WARN{NC} | "
          f"{G}{sum(1 for r in results if r['status']=='PASS')} PASS{NC}\n")

if __name__ == "__main__":
    main()