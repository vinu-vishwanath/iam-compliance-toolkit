"""Fictional sample data so the scripts can be run without an Okta org.

Dates are generated relative to today, so the demo always produces the
same findings. All names and emails are made up (example.com).
"""

from datetime import datetime, timedelta, timezone


def _ago(days):
    if days is None:
        return None
    moment = datetime.now(timezone.utc) - timedelta(days=days)
    return moment.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _user(uid, login, first, last, status, created_days, last_login_days):
    return {
        "id": uid,
        "status": status,
        "created": _ago(created_days),
        "lastLogin": _ago(last_login_days),
        "profile": {
            "login": login,
            "email": login,
            "firstName": first,
            "lastName": last,
        },
    }


USERS = [
    _user("u01", "asha.rao@example.com", "Asha", "Rao", "ACTIVE", 900, 3),
    _user("u02", "rahul.menon@example.com", "Rahul", "Menon", "ACTIVE", 700, 120),
    _user("u03", "priya.nair@example.com", "Priya", "Nair", "ACTIVE", 60, None),
    _user("u04", "john.smith@example.com", "John", "Smith", "SUSPENDED", 800, 200),
    _user("u05", "meera.k@example.com", "Meera", "K", "ACTIVE", 300, 10),
    _user("u06", "david.lee@example.com", "David", "Lee", "ACTIVE", 500, 5),
    _user("u07", "svc-backup@example.com", "Backup", "Service", "ACTIVE", 600, 2),
    _user("u08", "nina.p@example.com", "Nina", "P", "ACTIVE", 400, 1),
    _user("u09", "old.admin@example.com", "Old", "Admin", "ACTIVE", 1200, 150),
    _user("u10", "new.joiner@example.com", "New", "Joiner", "STAGED", 45, None),
]


def _factor(factor_type, status="ACTIVE"):
    return {"factorType": factor_type, "status": status}


FACTORS = {
    "u01": [_factor("webauthn"), _factor("push")],
    "u02": [_factor("push")],
    "u03": [],
    "u04": [_factor("push")],
    "u05": [_factor("sms")],
    "u06": [_factor("push")],
    "u07": [],
    "u08": [_factor("signed_nonce")],
    "u09": [_factor("push")],
    "u10": [],
}


def _role(role_type):
    return {"type": role_type, "status": "ACTIVE", "assignmentType": "USER"}


ROLES = {
    "u01": [_role("SUPER_ADMIN")],
    "u06": [_role("ORG_ADMIN")],
    "u07": [_role("SUPER_ADMIN")],
    "u08": [_role("SUPER_ADMIN")],
    "u09": [_role("SUPER_ADMIN")],
}


class DemoClient:
    """Same read methods as OktaClient, backed by the sample data above."""

    def list_users(self):
        return iter(USERS)

    def list_factors(self, user_id):
        return FACTORS.get(user_id, [])

    def list_roles(self, user_id):
        return ROLES.get(user_id, [])
