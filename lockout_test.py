#!/usr/bin/env python3
"""
WSTG 4.4.3 - Testing for Weak Lock Out Mechanism
Sends repeated failed logins and checks whether lockout is enforced.
"""

import argparse
import json
import time
import requests
import urllib3

urllib3.disable_warnings()


def run_lockout_test(url, user_field, pass_field, username, attempts, output):
    results = {
        "test": "4.4.3 - Lockout Mechanism",
        "target": url,
        "username": username,
        "attempts": [],
        "lockout_detected_at": None,
        "captcha_detected": False,
        "pass": False,
    }

    session = requests.Session()
    session.verify = False

    for i in range(1, attempts + 1):
        payload = {user_field: username, pass_field: f"WrongPassword{i}!"}
        try:
            start = time.time()
            resp = session.post(url, data=payload, timeout=10, allow_redirects=True)
            elapsed = round(time.time() - start, 3)

            entry = {
                "attempt": i,
                "status_code": resp.status_code,
                "elapsed_s": elapsed,
                "body_length": len(resp.text),
            }

            body_lower = resp.text.lower()

            # Detect lockout indicators
            if any(kw in body_lower for kw in ["locked", "too many", "temporarily", "blocked", "rate limit"]):
                entry["lockout_hint"] = True
                results["lockout_detected_at"] = i
                results["pass"] = True
                print(f"  [LOCKED] Attempt {i}: lockout detected (HTTP {resp.status_code})")
                results["attempts"].append(entry)
                break

            # Detect CAPTCHA
            if any(kw in body_lower for kw in ["captcha", "recaptcha", "hcaptcha"]):
                entry["captcha_hint"] = True
                results["captcha_detected"] = True
                results["pass"] = True

            print(f"  Attempt {i}: HTTP {resp.status_code}, {elapsed}s, {len(resp.text)} bytes")
            results["attempts"].append(entry)
            time.sleep(0.5)

        except requests.RequestException as exc:
            print(f"  Attempt {i}: ERROR - {exc}")
            results["attempts"].append({"attempt": i, "error": str(exc)})

    if results["lockout_detected_at"] is None and not results["captcha_detected"]:
        print(f"\n  [FAIL] No lockout detected after {attempts} attempts.")
    else:
        print(f"\n  [PASS] Lockout/CAPTCHA triggered at attempt {results['lockout_detected_at']}.")

    with open(output, "w") as f:
        json.dump(results, f, indent=2)

    return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="WSTG 4.4.3 Lockout Test")
    parser.add_argument("--url",        required=True)
    parser.add_argument("--user-field", required=True)
    parser.add_argument("--pass-field", required=True)
    parser.add_argument("--username",   required=True)
    parser.add_argument("--attempts",   type=int, default=20)
    parser.add_argument("--output",     required=True)
    args = parser.parse_args()

    run_lockout_test(
        args.url, args.user_field, args.pass_field,
        args.username, args.attempts, args.output
    )
