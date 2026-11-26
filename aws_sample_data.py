"""Fictional AWS IAM data so aws_iam_audit.py can run without an AWS account.

The credential report rows follow the real AWS credential report format.
Dates are generated relative to today, so the demo always produces the
same findings. All user names are made up.
"""

from datetime import datetime, timedelta, timezone

NA = "N/A"


def _ago(days):
    if days is None:
        return NA
    moment = datetime.now(timezone.utc) - timedelta(days=days)
    return moment.strftime("%Y-%m-%dT%H:%M:%S+00:00")


def _row(user, created, password=None, password_used=None, mfa=False,
         key1=None, key1_used=None, key2=None, key2_used=None):
    """password/key values are 'days ago' for when they were created; None means absent."""
    is_root = user == "<root_account>"
    if is_root:
        password_enabled = "not_supported"
    else:
        password_enabled = "true" if password is not None else "false"
    return {
        "user": user,
        "arn": f"arn:aws:iam::111122223333:{'root' if is_root else 'user/' + user}",
        "user_creation_time": _ago(created),
        "password_enabled": password_enabled,
        "password_last_used": _ago(password_used) if (password is not None or is_root) else NA,
        "mfa_active": "true" if mfa else "false",
        "access_key_1_active": "true" if key1 is not None else "false",
        "access_key_1_last_rotated": _ago(key1),
        "access_key_1_last_used_date": _ago(key1_used) if key1 is not None else NA,
        "access_key_2_active": "true" if key2 is not None else "false",
        "access_key_2_last_rotated": _ago(key2),
        "access_key_2_last_used_date": _ago(key2_used) if key2 is not None else NA,
    }


CREDENTIAL_REPORT = [
    # Root user: MFA on, but it still has an access key (a finding)
    _row("<root_account>", 1500, password_used=40, mfa=True, key1=900, key1_used=300),
    # Healthy admin: console with MFA, used recently
    _row("asha.rao", 800, password=800, password_used=2, mfa=True),
    # Console user without MFA
    _row("rahul.menon", 400, password=400, password_used=5),
    # Inactive console user (MFA on, last sign-in 130 days ago)
    _row("priya.nair", 600, password=600, password_used=130, mfa=True),
    # Created 60 days ago, never signed in
    _row("new.contractor", 60, password=60, password_used=None, mfa=False),
    # CI service user: key used daily but 400 days old (not rotated)
    _row("svc-ci-deploy", 500, key1=400, key1_used=1),
    # Service user whose key has not been used for 200 days
    _row("svc-legacy-backup", 900, key1=700, key1_used=200),
    # Admin with MFA, active, but there are too many admins overall
    _row("david.lee", 300, password=300, password_used=10, mfa=True),
    # Old admin: inactive for 150 days
    _row("old.admin", 1200, password=1200, password_used=150, mfa=True),
]

# Users holding AdministratorAccess, directly or through a group
ADMIN_USERS = {"asha.rao", "david.lee", "old.admin", "rahul.menon"}


class DemoAWS:
    """Same methods as the live AWS reader in aws_iam_audit.py."""

    def credential_report(self):
        return list(CREDENTIAL_REPORT)

    def admin_users(self):
        return set(ADMIN_USERS)
