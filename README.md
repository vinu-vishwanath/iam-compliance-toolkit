# Okta IAM Compliance Toolkit

Read-only Python scripts that turn two common Okta access controls into repeatable, evidence-producing checks, plus a write-up mapping IAM controls to SOC 2 and ISO 27001.

| File | Control | What it does |
|---|---|---|
| `inactive_users_review.py` | Periodic access review | Flags inactive, never-used, stale pending and suspended accounts |
| `mfa_admin_audit.py` | MFA and privileged access | Flags users without MFA, weak-factor-only users, admins without phishing-resistant MFA, dormant admins and too many Super Admins |
| `docs/iam-control-mapping.md` | Write-up | Maps IAM controls to SOC 2 (CC6, CC7) and ISO 27001:2022 Annex A, with the audit evidence each one needs |

Both scripts only make `GET` requests. They never change anything in Okta.

## Quick start (no Okta account needed)

```bash
pip install -r requirements.txt
python inactive_users_review.py --demo
python mfa_admin_audit.py --demo
```

Demo mode uses fictional sample users and writes CSV reports to `reports/`.

Example output:

```text
MFA and admin audit run at 2026-11-25 12:59 UTC
Active users: 8 | Admins: 5 | Super Admins: 4 (limit 3)
  High   NO_MFA                       2
  Medium WEAK_MFA_ONLY                1
  High   ADMIN_NO_PHISHING_RESISTANT  2
  High   ADMIN_DORMANT                1
  High   TOO_MANY_SUPER_ADMINS        1
Report written to reports/mfa_admin_audit.csv
```

## Running against a real Okta org

1. Use a test org, for example a free [Okta Integrator Free Plan](https://developer.okta.com/signup/) org. Do not point this at a production tenant without approval.
2. Create credentials with read-only access, ideally an OAuth 2.0 service app with `okta.users.read` and `okta.roles.read` scopes, or an API token created by a Read-Only Administrator.
3. Set environment variables (never commit tokens):

```bash
export OKTA_ORG_URL="https://your-org.okta.com"
export OKTA_ACCESS_TOKEN="..."   # OAuth access token, or:
export OKTA_API_TOKEN="..."      # SSWS API token
```

4. Run the checks:

```bash
python inactive_users_review.py --days 90 --grace 30
python mfa_admin_audit.py --max-super-admins 3 --dormant-days 90
```

## Options

| Option | Script | Default | Meaning |
|---|---|---|---|
| `--days` | inactive review | 90 | Days without sign-in before an account is flagged |
| `--grace` | inactive review | 30 | Days a new account can stay unused or pending |
| `--max-super-admins` | MFA/admin audit | 3 | Allowed number of Super Admins |
| `--dormant-days` | MFA/admin audit | 90 | Days without sign-in before an admin is flagged |
| `--output` | both | `reports/...csv` | Report path |
| `--fail-on-findings` | both | off | Exit with code 1 when anything is flagged |
| `--demo` | both | off | Use built-in sample data |

## Continuous control testing

With `--fail-on-findings`, each script can run on a schedule (cron, GitHub Actions or a CI job). A failed run means the control has drifted, and the CSV report is the evidence for follow-up. This supports continuous compliance instead of a once-a-quarter review.

## Design notes

- Handles Okta pagination (`Link: rel="next"`) and rate limits (HTTP 429 with `X-Rate-Limit-Reset`).
- The MFA audit makes two API calls per active user, so large orgs take longer.
- Phishing-resistant factors are treated as `webauthn`, `u2f` and `signed_nonce` (Okta FastPass). Weak factors are `sms`, `call`, `email` and `question`.

## Project structure

```text
okta-iam-compliance-toolkit/
├── okta_client.py              # read-only Okta API client
├── sample_data.py              # fictional demo data
├── inactive_users_review.py    # access review check
├── mfa_admin_audit.py          # MFA and privileged access check
├── docs/
│   └── iam-control-mapping.md  # SOC 2 / ISO 27001 mapping write-up
└── requirements.txt
```
