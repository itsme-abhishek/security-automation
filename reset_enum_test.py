#!/usr/bin/env python3
"""
WSTG 4.4.9 - Weak Password Change or Reset Functionalities
Tests user enumeration via timing and response differences on reset endpoint.
"""

import argparse
import json
import time
import requests
import urllib3

urllib3.disable_warnings()

RESET_PATHS  = ["/forgot-password", "/reset-password", "/account/reset",
                "/api/forgot", "/api/password-reset"]
VALID_USERS  = ["admin", "administrator", "user@example.com", "test@test.com"]
INVALID_USER = "nonexistent_user_xyz123@invalid-domain.tld"


def probe_reset(base_url: str, output: str):
    results = {
        "test": "4.4.9 - Password Reset",
        "target": base_url,
        "reset_endpoints_found": [],
        "enumeration_risk": False,
        "findings": [],
        "pass": True,
    }

    session = requests.Session()
    session.verify = False

    # Discover reset endpoint
    reset_url = None
    for path in RESET_PATHS:
        try:
            r = session.get(base_url + path, timeout=5)
            if r.status_code not in (404, 410):
                results["reset_endpoints_found"].append(base_url + path)
                reset_url = base_url + path
                print(f"  Found reset endpoint: {base_url + path} (HTTP {r.status_code})")
        except Exception:
            pass

    if not reset_url:
        print("  No reset endpoint found — skipping enumeration test.")
        with open(output, "w") as f:
            json.dump(results, f, indent=2)
        return

    # Timing & response-body enumeration test
    responses = {}
    for user in VALID_USERS + [INVALID_USER]:
        try:
            start = time.time()
            r = session.post(
                reset_url,
                data={"email": user, "username": user},
                timeout=10,
                allow_redirects=True,
            )
            elapsed = round(time.time() - start, 3)
            responses[user] = {
                "status": r.status_code,
                "elapsed": elapsed,
                "length":  len(r.text),
                "snippet": r.text[:200],
            }
            print(f"  {user}: HTTP {r.status_code}, {elapsed}s, {len(r.text)} bytes")
        except Exception as e:
            responses[user] = {"error": str(e)}

    # Compare invalid vs valid
    invalid_resp = responses.get(INVALID_USER, {})
    for user in VALID_USERS:
        v = responses.get(user, {})
        if "status" in v and "status" in invalid_resp:
            if v["status"] != invalid_resp["status"]:
                msg = f"Different HTTP status for valid ({v['status']}) vs invalid ({invalid_resp['status']}) user"
                results["findings"].append(msg)
                results["enumeration_risk"] = True
                results["pass"] = False
                print(f"  [FAIL] {msg}")
            if abs(v.get("length", 0) - invalid_resp.get("length", 0)) > 50:
                msg = f"Response length differs for valid ({v['length']}) vs invalid ({invalid_resp['length']}) user — enumeration possible"
                results["findings"].append(msg)
                results["enumeration_risk"] = True
                results["pass"] = False
                print(f"  [FAIL] {msg}")

    if not results["findings"]:
        print("  [PASS] No obvious user enumeration via password reset.")

    results["raw_responses"] = responses

    with open(output, "w") as f:
        json.dump(results, f, indent=2)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Password reset enum tester")
    parser.add_argument("--url",    required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    probe_reset(args.url, args.output)
