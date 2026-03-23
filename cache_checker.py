#!/usr/bin/env python3
"""
WSTG 4.4.6 - Browser Cache Weaknesses
Checks whether authenticated pages set correct no-cache directives.
"""

import argparse
import re


def check_cache_headers(header_file: str):
    issues = []
    passed = []

    with open(header_file) as f:
        raw = f.read().lower()

    # Check Cache-Control
    cc_match = re.search(r"cache-control:\s*(.+)", raw)
    if cc_match:
        cc_val = cc_match.group(1).strip()
        if "no-store" in cc_val:
            passed.append("Cache-Control: no-store present")
        else:
            issues.append(f"Cache-Control missing 'no-store' (found: {cc_val})")
        if "no-cache" in cc_val:
            passed.append("Cache-Control: no-cache present")
        else:
            issues.append(f"Cache-Control missing 'no-cache' (found: {cc_val})")
        if "private" in cc_val:
            passed.append("Cache-Control: private present")
        else:
            issues.append("Cache-Control missing 'private' directive")
    else:
        issues.append("Cache-Control header entirely absent on login page")

    # Check Pragma (legacy)
    if "pragma: no-cache" in raw:
        passed.append("Pragma: no-cache present")
    else:
        issues.append("Pragma: no-cache missing (older proxy concern)")

    for p in passed:
        print(f"  [PASS] {p}")
    for i in issues:
        print(f"  [FAIL] {i}")

    if not issues:
        print("  [PASS] Cache headers correctly configured.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Cache header checker")
    parser.add_argument("--header-file", required=True)
    args = parser.parse_args()
    check_cache_headers(args.header_file)
