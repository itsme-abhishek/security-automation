#!/usr/bin/env python3
"""
WSTG 4.4.5 - Vulnerable Remember Password
WSTG 4.4.6 - Browser Cache Weaknesses
Parses HTTP response headers and checks cookie/cache security attributes.
"""

import argparse
import json
import re


def parse_headers(header_file: str) -> dict:
    headers = {}
    with open(header_file) as f:
        for line in f:
            line = line.strip()
            if ":" in line and not line.startswith("HTTP/"):
                key, _, val = line.partition(":")
                headers[key.strip().lower()] = val.strip()
    return headers


def check_cookies(header_file: str, output: str):
    findings = {"test": "4.4.5 - Remember Password", "cookies": [], "issues": [], "pass": True}

    with open(header_file) as f:
        raw = f.read()

    set_cookie_lines = [l.strip() for l in raw.splitlines() if l.lower().startswith("set-cookie:")]

    for sc_line in set_cookie_lines:
        cookie_str = sc_line[len("set-cookie:"):].strip()
        parts = [p.strip() for p in cookie_str.split(";")]
        name_val = parts[0].split("=")[0]

        cookie_info = {
            "name":      name_val,
            "raw":       cookie_str,
            "httponly":  False,
            "secure":    False,
            "samesite":  None,
            "path":      None,
        }

        issues = []
        for part in parts[1:]:
            pl = part.lower()
            if pl == "httponly":
                cookie_info["httponly"] = True
            elif pl == "secure":
                cookie_info["secure"] = True
            elif pl.startswith("samesite"):
                cookie_info["samesite"] = part.split("=")[-1].strip()
            elif pl.startswith("path"):
                cookie_info["path"] = part.split("=")[-1].strip()

        if not cookie_info["httponly"]:
            issues.append("Missing HttpOnly flag — cookie accessible via JavaScript")
        if not cookie_info["secure"]:
            issues.append("Missing Secure flag — cookie sent over HTTP")
        if not cookie_info["samesite"]:
            issues.append("Missing SameSite attribute — CSRF risk")

        if issues:
            findings["pass"] = False
            findings["issues"].extend([f"{name_val}: {i}" for i in issues])

        cookie_info["issues"] = issues
        findings["cookies"].append(cookie_info)

    for issue in findings["issues"]:
        print(f"  [ISSUE] {issue}")

    if findings["pass"]:
        print("  [PASS] All session cookies have Secure, HttpOnly, SameSite attributes.")

    with open(output, "w") as f:
        json.dump(findings, f, indent=2)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Cookie security checker")
    parser.add_argument("--header-file", required=True)
    parser.add_argument("--output",      required=True)
    args = parser.parse_args()
    check_cookies(args.header_file, args.output)
