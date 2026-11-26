#!/usr/bin/env python3
"""MFA and privileged access audit for Okta.

Control objectives
    Every active user has MFA enrolled (SOC 2 CC6.1, ISO 27001:2022 A.8.5)
    Admin access is limited, strongly authenticated and in active use
    (SOC 2 CC6.3, ISO 27001:2022 A.8.2)

Findings
    NO_MFA                     High    active user with no active MFA factor
    WEAK_MFA_ONLY              Medium  only SMS, voice call, email or security question
    ADMIN_NO_PHISHING_RESISTANT High   admin without FIDO2/WebAuthn or Okta FastPass
    ADMIN_DORMANT              High    admin with no sign-in for --dormant-days days
    TOO_MANY_SUPER_ADMINS      High    org has more Super Admins than --max-super-admins

Usage
    python mfa_admin_audit.py --demo
    python mfa_admin_audit.py --max-super-admins 3 --output reports/mfa_admin.csv

Note: this makes two API calls per active user (factors and roles), so a
large org will take a while. Rate limits are handled automatically.
"""

import argparse
import csv
import os
import sys
from datetime import datetime, timezone

from okta_client import get_client

WEAK_FACTORS = {"sms", "call", "email", "question"}
PHISHING_RESISTANT_FACTORS = {"webauthn", "u2f", "signed_nonce"}

ACTIONS = {
    "NO_MFA": "Enforce MFA enrollment through the authentication policy; confirm service accounts are documented exceptions",
    "WEAK_MFA_ONLY": "Move the user to Okta Verify or a FIDO2 security key",
    "ADMIN_NO_PHISHING_RESISTANT": "Require a phishing-resistant authenticator for the admin console",
    "ADMIN_DORMANT": "Remove the admin role or confirm continued need with the role owner",
    "TOO_MANY_SUPER_ADMINS": "Reduce Super Admins to the agreed minimum; use scoped admin roles instead",
}

SEVERITY = {
    "NO_MFA": "High",
    "WEAK_MFA_ONLY": "Medium",
    "ADMIN_NO_PHISHING_RESISTANT": "High",
    "ADMIN_DORMANT": "High",
    "TOO_MANY_SUPER_ADMINS": "High",
}


def parse_okta_date(value):
    if not value:
        return None
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def audit_user(factor_types, role_types, last_login_days, dormant_days):
    """Return the list of finding codes for one active user."""
    findings = []
    if not factor_types:
        findings.append("NO_MFA")
    elif factor_types <= WEAK_FACTORS:
        findings.append("WEAK_MFA_ONLY")

    if role_types:
        if factor_types and not factor_types & PHISHING_RESISTANT_FACTORS:
            findings.append("ADMIN_NO_PHISHING_RESISTANT")
        if last_login_days is not None and last_login_days > dormant_days:
            findings.append("ADMIN_DORMANT")
    return findings


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--max-super-admins", type=int, default=3, help="allowed number of Super Admins (default 3)")
    parser.add_argument("--dormant-days", type=int, default=90, help="admin inactivity threshold in days (default 90)")
    parser.add_argument("--output", default="reports/mfa_admin_audit.csv", help="CSV report path")
    parser.add_argument("--demo", action="store_true", help="use built-in sample data instead of a live Okta org")
    parser.add_argument("--fail-on-findings", action="store_true", help="exit with code 1 if anything is flagged (for scheduled checks)")
    args = parser.parse_args()

    client = get_client(args.demo)
    now = datetime.now(timezone.utc)
    rows = []
    reviewed = 0
    admins = 0
    super_admins = []

    for user in client.list_users():
        if user.get("status") != "ACTIVE":
            continue
        reviewed += 1
        factors = client.list_factors(user["id"])
        roles = client.list_roles(user["id"])

        factor_types = {f.get("factorType") for f in factors if f.get("status") == "ACTIVE"}
        role_types = {r.get("type") for r in roles if r.get("status", "ACTIVE") == "ACTIVE"}
        last_login = parse_okta_date(user.get("lastLogin"))
        last_login_days = (now - last_login).days if last_login else None

        login = user.get("profile", {}).get("login", "")
        if role_types:
            admins += 1
        if "SUPER_ADMIN" in role_types:
            super_admins.append(login)

        for finding in audit_user(factor_types, role_types, last_login_days, args.dormant_days):
            rows.append(
                {
                    "login": login,
                    "admin_roles": ";".join(sorted(role_types)) or "none",
                    "active_factors": ";".join(sorted(factor_types)) or "none",
                    "last_login": user.get("lastLogin") or "never",
                    "finding": finding,
                    "severity": SEVERITY[finding],
                    "recommended_action": ACTIONS[finding],
                }
            )

    if len(super_admins) > args.max_super_admins:
        rows.append(
            {
                "login": "ORG-LEVEL",
                "admin_roles": f"SUPER_ADMIN x{len(super_admins)}: " + ";".join(super_admins),
                "active_factors": "",
                "last_login": "",
                "finding": "TOO_MANY_SUPER_ADMINS",
                "severity": SEVERITY["TOO_MANY_SUPER_ADMINS"],
                "recommended_action": ACTIONS["TOO_MANY_SUPER_ADMINS"],
            }
        )

    os.makedirs(os.path.dirname(args.output) or ".", exist_ok=True)
    fields = ["login", "admin_roles", "active_factors", "last_login", "finding", "severity", "recommended_action"]
    with open(args.output, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)

    print(f"MFA and admin audit run at {now:%Y-%m-%d %H:%M} UTC")
    print(f"Active users: {reviewed} | Admins: {admins} | Super Admins: {len(super_admins)} (limit {args.max_super_admins})")
    for code in ACTIONS:
        count = sum(1 for row in rows if row["finding"] == code)
        if count:
            print(f"  {SEVERITY[code]:<6} {code:<28} {count}")
    print(f"Report written to {args.output}")

    if args.fail_on_findings and rows:
        sys.exit(1)


if __name__ == "__main__":
    main()
