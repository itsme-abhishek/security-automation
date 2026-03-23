#!/usr/bin/env python3
"""
WSTG 4.4.7 - Weak Password Policy
Tests the login and/or registration endpoint with known-weak passwords.
"""

import argparse
import json
import requests
import urllib3

urllib3.disable_warnings()

WEAK_PASSWORDS = [
    "password", "123456", "password1", "abc123",
    "letmein", "qwerty", "111111", "12345678",
    "password123", "admin", "welcome", "login",
    "P@ssw0rd",   # Common "complex" bypass
    "a",          # Single character
    "aa",         # Two characters
]


def test_password_policy(url, login_url, output):
    results = {
        "test": "4.4.7 - Password Policy",
        "target": url,
        "weak_passwords_accepted": [],
        "issues": [],
        "pass": True,
    }

    session = requests.Session()
    session.verify = False

    # Try to find a change-password or register endpoint
    probe_paths = ["/register", "/signup", "/account/password", "/change-password", "/api/register"]
    accessible = []
    for path in probe_paths:
        try:
            r = session.get(url + path, timeout=5)
            if r.status_code not in (404, 403, 410):
                accessible.append(url + path)
                print(f"  Found potential registration/change endpoint: {url + path} (HTTP {r.status_code})")
        except Exception:
            pass

    # Check login with weak passwords (response-length heuristic)
    print("  Testing weak passwords against login endpoint...")
    baseline = None
    for pw in WEAK_PASSWORDS:
        try:
            r = session.post(
                login_url,
                data={"username": "admin", "password": pw},
                timeout=8,
                allow_redirects=True,
                verify=False,
            )
            if baseline is None:
                baseline = len(r.text)

            delta = abs(len(r.text) - baseline)
            if r.status_code in (200,) and delta > 200:
                results["weak_passwords_accepted"].append(pw)
                results["pass"] = False
                print(f"  [SUSPECT] '{pw}' may have been accepted (response delta: {delta})")
            else:
                print(f"  [OK] '{pw}' rejected (HTTP {r.status_code})")
        except Exception as e:
            print(f"  ERROR testing '{pw}': {e}")

    if not results["weak_passwords_accepted"]:
        print("  [PASS] No obvious weak password acceptance detected.")
    else:
        results["issues"].append(
            f"Potentially weak passwords accepted: {results['weak_passwords_accepted']}"
        )

    results["accessible_endpoints"] = accessible

    with open(output, "w") as f:
        json.dump(results, f, indent=2)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Password policy tester")
    parser.add_argument("--url",       required=True)
    parser.add_argument("--login-url", required=True)
    parser.add_argument("--output",    required=True)
    args = parser.parse_args()
    test_password_policy(args.url, args.login_url, args.output)
