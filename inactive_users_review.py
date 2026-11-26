#!/usr/bin/env python3
"""Access review: flag inactive, never-used and stale Okta accounts.

Control objective: user access is removed or reviewed when it is no longer
needed (SOC 2 CC6.2 / CC6.3, ISO 27001:2022 A.5.16 / A.5.18).

Findings
    INACTIVE              ACTIVE user with no sign-in for --days days
    NEVER_LOGGED_IN       ACTIVE user created more than --grace days ago
                          who has never signed in
    STALE_PENDING         STAGED / PROVISIONED user not activated within
                          --grace days
    SUSPENDED_REVIEW      SUSPENDED user, confirm whether to deprovision

Usage
    python inactive_users_review.py --demo
    python inactive_users_review.py --days 90 --grace 30 --output reports/inactive.csv
"""

import argparse
import csv
import os
import sys
from datetime import datetime, timezone

from okta_client import get_client

PENDING_STATUSES = {"STAGED", "PROVISIONED"}

ACTIONS = {
    "INACTIVE": "Confirm with manager; disable or deprovision if no longer required",
    "NEVER_LOGGED_IN": "Confirm the account is needed; remove if created in error",
    "STALE_PENDING": "Activate if the joiner started, otherwise deprovision",
    "SUSPENDED_REVIEW": "Deprovision if the user has left, or record the reason for suspension",
}


def parse_okta_date(value):
    if not value:
        return None
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def days_since(moment, now):
    return (now - moment).days if moment else None


def review_user(user, now, inactive_days, grace_days):
    """Return the finding code for one user, or None if no action is needed."""
    status = user.get("status")
    created = days_since(parse_okta_date(user.get("created")), now)
    last_login = days_since(parse_okta_date(user.get("lastLogin")), now)

    if status == "SUSPENDED":
        return "SUSPENDED_REVIEW"
    if status in PENDING_STATUSES:
        if created is not None and created > grace_days:
            return "STALE_PENDING"
        return None
    if status == "ACTIVE":
        if last_login is None:
            if created is not None and created > grace_days:
                return "NEVER_LOGGED_IN"
            return None
        if last_login > inactive_days:
            return "INACTIVE"
    return None


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--days", type=int, default=90, help="inactivity threshold in days (default 90)")
    parser.add_argument("--grace", type=int, default=30, help="grace period for new accounts in days (default 30)")
    parser.add_argument("--output", default="reports/inactive_users_review.csv", help="CSV report path")
    parser.add_argument("--demo", action="store_true", help="use built-in sample data instead of a live Okta org")
    parser.add_argument("--fail-on-findings", action="store_true", help="exit with code 1 if anything is flagged (for scheduled checks)")
    args = parser.parse_args()

    client = get_client(args.demo)
    now = datetime.now(timezone.utc)
    rows = []
    total = 0

    for user in client.list_users():
        total += 1
        finding = review_user(user, now, args.days, args.grace)
        if not finding:
            continue
        profile = user.get("profile", {})
        last_login = parse_okta_date(user.get("lastLogin"))
        rows.append(
            {
                "login": profile.get("login", ""),
                "name": f"{profile.get('firstName', '')} {profile.get('lastName', '')}".strip(),
                "status": user.get("status", ""),
                "created": user.get("created", ""),
                "last_login": user.get("lastLogin") or "never",
                "days_since_login": days_since(last_login, now) if last_login else "",
                "finding": finding,
                "recommended_action": ACTIONS[finding],
            }
        )

    os.makedirs(os.path.dirname(args.output) or ".", exist_ok=True)
    fields = ["login", "name", "status", "created", "last_login", "days_since_login", "finding", "recommended_action"]
    with open(args.output, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)

    print(f"Access review run at {now:%Y-%m-%d %H:%M} UTC")
    print(f"Users reviewed: {total} | Flagged: {len(rows)} | Threshold: {args.days} days")
    for code in ACTIONS:
        count = sum(1 for row in rows if row["finding"] == code)
        if count:
            print(f"  {code:<18} {count}")
    print(f"Report written to {args.output}")

    if args.fail_on_findings and rows:
        sys.exit(1)


if __name__ == "__main__":
    main()
