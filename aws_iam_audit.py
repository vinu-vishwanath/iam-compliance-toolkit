#!/usr/bin/env python3
"""AWS IAM access audit: MFA, inactive users, access keys and administrators.

Reads the AWS IAM credential report (one CSV covering every IAM user and the
root user) plus the list of users holding the AWS managed AdministratorAccess
policy. Read-only: it generates the credential report but changes nothing.

Control objectives
    Strong authentication for every console user and the root user
        (SOC 2 CC6.1, ISO 27001:2022 A.5.17 / A.8.5)
    Unused access is removed (SOC 2 CC6.2, ISO 27001:2022 A.5.18)
    Long-lived credentials are rotated (SOC 2 CC6.1, ISO 27001:2022 A.5.17)
    Administrator access is limited (SOC 2 CC6.3, ISO 27001:2022 A.8.2)

Findings
    ROOT_NO_MFA              High    root user has no MFA
    ROOT_ACCESS_KEY          High    root user has an active access key
    CONSOLE_NO_MFA           High    IAM user can sign in to the console without MFA
    INACTIVE_USER            Medium  no password or access key use for --days days
    NEVER_USED               Medium  created more than --grace days ago, never used
    ACCESS_KEY_NOT_ROTATED   Medium  active key older than --key-age days
    ACCESS_KEY_UNUSED        Medium  active key never used, or unused for --days days
    TOO_MANY_ADMINS          High    more AdministratorAccess users than --max-admins

Usage
    python aws_iam_audit.py --demo
    python aws_iam_audit.py --profile audit --days 90 --key-age 90 --max-admins 2

Live mode needs boto3 and read permissions: iam:GenerateCredentialReport,
iam:GetCredentialReport, iam:ListEntitiesForPolicy and iam:GetGroup
(all included in the AWS managed SecurityAudit policy).
"""

import argparse
import csv
import io
import os
import sys
import time
from datetime import datetime, timezone

ROOT = "<root_account>"
ADMIN_POLICY_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"

SEVERITY = {
    "ROOT_NO_MFA": "High",
    "ROOT_ACCESS_KEY": "High",
    "CONSOLE_NO_MFA": "High",
    "INACTIVE_USER": "Medium",
    "NEVER_USED": "Medium",
    "ACCESS_KEY_NOT_ROTATED": "Medium",
    "ACCESS_KEY_UNUSED": "Medium",
    "TOO_MANY_ADMINS": "High",
}

ACTIONS = {
    "ROOT_NO_MFA": "Enable MFA on the root user immediately (hardware or passkey preferred)",
    "ROOT_ACCESS_KEY": "Delete the root access key; use IAM roles for automation",
    "CONSOLE_NO_MFA": "Require MFA for this user, or remove console access if not needed",
    "INACTIVE_USER": "Confirm with the owner; disable credentials or remove the user",
    "NEVER_USED": "Confirm the user is needed; remove if created in error",
    "ACCESS_KEY_NOT_ROTATED": "Rotate the key, or replace it with a role and temporary credentials",
    "ACCESS_KEY_UNUSED": "Deactivate and delete the unused key",
    "TOO_MANY_ADMINS": "Reduce AdministratorAccess to the agreed minimum; use least-privilege policies",
}


class LiveAWS:
    """Read-only access to IAM through boto3."""

    def __init__(self, profile=None):
        try:
            import boto3
        except ImportError:
            raise SystemExit("boto3 is required for live mode: pip install boto3 (or run with --demo)")
        session = boto3.Session(profile_name=profile) if profile else boto3.Session()
        self.iam = session.client("iam")

    def credential_report(self, timeout=60):
        """Generate (or reuse) the credential report and return its rows."""
        deadline = time.time() + timeout
        while self.iam.generate_credential_report()["State"] != "COMPLETE":
            if time.time() > deadline:
                raise RuntimeError("Credential report was not ready in time; try again shortly")
            time.sleep(2)
        content = self.iam.get_credential_report()["Content"].decode("utf-8")
        return list(csv.DictReader(io.StringIO(content)))

    def admin_users(self):
        """Users with AdministratorAccess attached directly or through a group."""
        admins = set()
        groups = set()
        paginator = self.iam.get_paginator("list_entities_for_policy")
        for page in paginator.paginate(PolicyArn=ADMIN_POLICY_ARN):
            admins.update(u["UserName"] for u in page.get("PolicyUsers", []))
            groups.update(g["GroupName"] for g in page.get("PolicyGroups", []))
        group_pages = self.iam.get_paginator("get_group")
        for group in groups:
            for page in group_pages.paginate(GroupName=group):
                admins.update(u["UserName"] for u in page.get("Users", []))
        return admins


def get_source(demo, profile):
    if demo:
        from aws_sample_data import DemoAWS

        return DemoAWS()
    return LiveAWS(profile)


def parse_date(value):
    """Credential report dates are ISO 8601; N/A, no_information etc. mean no date."""
    if not value or not value[0].isdigit():
        return None
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def days_since(value, now):
    moment = parse_date(value)
    return (now - moment).days if moment else None


def is_true(value):
    return str(value).lower() == "true"


def audit_row(row, now, inactive_days, grace_days, key_age_days):
    """Return a list of (finding, detail) tuples for one credential report row."""
    findings = []
    user = row["user"]
    active_keys = [n for n in (1, 2) if is_true(row.get(f"access_key_{n}_active"))]

    if user == ROOT:
        if not is_true(row.get("mfa_active")):
            findings.append(("ROOT_NO_MFA", "root user has no MFA device"))
        if active_keys:
            findings.append(("ROOT_ACCESS_KEY", f"{len(active_keys)} active root access key(s)"))
        return findings

    if is_true(row.get("password_enabled")) and not is_true(row.get("mfa_active")):
        findings.append(("CONSOLE_NO_MFA", "console password enabled, no MFA device"))

    # Most recent use of any credential decides whether the user is active
    usage = [days_since(row.get("password_last_used"), now)]
    usage += [days_since(row.get(f"access_key_{n}_last_used_date"), now) for n in active_keys]
    usage = [d for d in usage if d is not None]
    created = days_since(row.get("user_creation_time"), now)

    if not usage:
        if created is not None and created > grace_days:
            findings.append(("NEVER_USED", f"created {created} days ago, no recorded sign-in or key use"))
    elif min(usage) > inactive_days:
        findings.append(("INACTIVE_USER", f"last activity {min(usage)} days ago"))

    for n in active_keys:
        age = days_since(row.get(f"access_key_{n}_last_rotated"), now)
        used = days_since(row.get(f"access_key_{n}_last_used_date"), now)
        if age is not None and age > key_age_days:
            findings.append(("ACCESS_KEY_NOT_ROTATED", f"key {n} is {age} days old"))
        if used is None and age is not None and age > grace_days:
            findings.append(("ACCESS_KEY_UNUSED", f"key {n} never used ({age} days old)"))
        elif used is not None and used > inactive_days:
            findings.append(("ACCESS_KEY_UNUSED", f"key {n} last used {used} days ago"))
    return findings


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--days", type=int, default=90, help="inactivity threshold in days (default 90)")
    parser.add_argument("--grace", type=int, default=30, help="grace period for new users and keys in days (default 30)")
    parser.add_argument("--key-age", type=int, default=90, help="maximum access key age in days (default 90)")
    parser.add_argument("--max-admins", type=int, default=2, help="allowed AdministratorAccess users (default 2)")
    parser.add_argument("--profile", help="AWS CLI profile to use (live mode)")
    parser.add_argument("--output", default="reports/aws_iam_audit.csv", help="CSV report path")
    parser.add_argument("--demo", action="store_true", help="use built-in sample data instead of a live AWS account")
    parser.add_argument("--fail-on-findings", action="store_true", help="exit with code 1 if anything is flagged (for scheduled checks)")
    args = parser.parse_args()

    source = get_source(args.demo, args.profile)
    now = datetime.now(timezone.utc)
    report = source.credential_report()
    admins = source.admin_users()
    rows = []

    for entry in report:
        user = entry["user"]
        for finding, detail in audit_row(entry, now, args.days, args.grace, args.key_age):
            rows.append(
                {
                    "user": user,
                    "is_admin": "yes" if user in admins else "no",
                    "finding": finding,
                    "severity": SEVERITY[finding],
                    "detail": detail,
                    "recommended_action": ACTIONS[finding],
                }
            )

    if len(admins) > args.max_admins:
        rows.append(
            {
                "user": "ACCOUNT-LEVEL",
                "is_admin": "",
                "finding": "TOO_MANY_ADMINS",
                "severity": SEVERITY["TOO_MANY_ADMINS"],
                "detail": f"{len(admins)} users with AdministratorAccess: " + ";".join(sorted(admins)),
                "recommended_action": ACTIONS["TOO_MANY_ADMINS"],
            }
        )

    # High severity first, then by user, so the report reads in priority order
    rows.sort(key=lambda r: (r["severity"] != "High", r["user"]))

    os.makedirs(os.path.dirname(args.output) or ".", exist_ok=True)
    fields = ["user", "is_admin", "finding", "severity", "detail", "recommended_action"]
    with open(args.output, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)

    iam_users = sum(1 for e in report if e["user"] != ROOT)
    print(f"AWS IAM audit run at {now:%Y-%m-%d %H:%M} UTC")
    print(f"IAM users: {iam_users} | Admins: {len(admins)} (limit {args.max_admins}) | Findings: {len(rows)}")
    for code in SEVERITY:
        count = sum(1 for row in rows if row["finding"] == code)
        if count:
            print(f"  {SEVERITY[code]:<6} {code:<24} {count}")
    print(f"Report written to {args.output}")

    if args.fail_on_findings and rows:
        sys.exit(1)


if __name__ == "__main__":
    main()
