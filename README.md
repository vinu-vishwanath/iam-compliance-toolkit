# Okta & AWS IAM Compliance Toolkit

Read-only Python scripts that turn common identity controls in **Okta** and **AWS IAM** into repeatable, evidence-producing checks, plus a write-up mapping IAM controls to SOC 2 and ISO 27001.

| File | Control | What it does |
|---|---|---|
| `inactive_users_review.py` | Okta: periodic access review | Flags inactive, never-used, stale pending and suspended accounts |
| `mfa_admin_audit.py` | Okta: MFA and privileged access | Flags users without MFA, weak-factor-only users, admins without phishing-resistant MFA, dormant admins and too many Super Admins |
| `aws_iam_audit.py` | AWS IAM: credentials and admin access | Flags root user risks, console users without MFA, inactive and never-used users, old or unused access keys, and too many administrators |
| `docs/iam-control-mapping.md` | Write-up | Maps IAM controls to SOC 2 (CC6, CC7) and ISO 27001:2022 Annex A, with the audit evidence each one needs |

The scripts are read-only. The Okta scripts only make `GET` requests. The AWS script reads the IAM credential report and policy assignments and changes nothing.

## Quick start (no Okta or AWS account needed)

```bash
pip install -r requirements.txt
python inactive_users_review.py --demo
python mfa_admin_audit.py --demo
python aws_iam_audit.py --demo
```

Demo mode uses fictional sample data and writes CSV reports to `reports/`.

Example output:

```text
AWS IAM audit run at 2026-11-26 15:06 UTC
IAM users: 8 | Admins: 4 (limit 2) | Findings: 11
  High   ROOT_ACCESS_KEY          1
  High   CONSOLE_NO_MFA           2
  Medium INACTIVE_USER            3
  Medium NEVER_USED               1
  Medium ACCESS_KEY_NOT_ROTATED   2
  Medium ACCESS_KEY_UNUSED        1
  High   TOO_MANY_ADMINS          1
Report written to reports/aws_iam_audit.csv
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

## Running against a real AWS account

1. Use credentials with read-only IAM permissions: `iam:GenerateCredentialReport`, `iam:GetCredentialReport`, `iam:ListEntitiesForPolicy` and `iam:GetGroup`. The AWS managed `SecurityAudit` policy includes these.
2. Configure them the usual way (`aws configure`, a named profile, or environment variables).
3. Run the check:

```bash
python aws_iam_audit.py --profile audit --days 90 --key-age 90 --max-admins 2
```

The script uses the [IAM credential report](https://docs.aws.amazon.com/IAM/latest/UserGuide/credential-reports.html), a single CSV that AWS generates for every IAM user and the root user, covering passwords, access keys and MFA. Administrators are users holding the AWS managed `AdministratorAccess` policy, either directly or through a group.

## Options

| Option | Script | Default | Meaning |
|---|---|---|---|
| `--days` | inactive review, AWS audit | 90 | Days without activity before an account or key is flagged |
| `--grace` | inactive review, AWS audit | 30 | Days a new account or key can stay unused |
| `--max-super-admins` | MFA/admin audit | 3 | Allowed number of Okta Super Admins |
| `--dormant-days` | MFA/admin audit | 90 | Days without sign-in before an Okta admin is flagged |
| `--key-age` | AWS audit | 90 | Maximum age of an active access key |
| `--max-admins` | AWS audit | 2 | Allowed number of users with AdministratorAccess |
| `--profile` | AWS audit | none | AWS CLI profile to use |
| `--output` | all | `reports/...csv` | Report path |
| `--fail-on-findings` | all | off | Exit with code 1 when anything is flagged |
| `--demo` | all | off | Use built-in sample data |

## Continuous control testing

With `--fail-on-findings`, each script can run on a schedule (cron, GitHub Actions or a CI job). A failed run means the control has drifted, and the CSV report is the evidence for follow-up. This supports continuous compliance instead of a once-a-quarter review.

## Design notes

- **Okta:** handles pagination (`Link: rel="next"`) and rate limits (HTTP 429 with `X-Rate-Limit-Reset`). The MFA audit makes two API calls per active user, so large orgs take longer. Phishing-resistant factors are treated as `webauthn`, `u2f` and `signed_nonce` (Okta FastPass). Weak factors are `sms`, `call`, `email` and `question`.
- **AWS:** a user's activity is the most recent use of their password or any active access key. The admin check covers the `AdministratorAccess` managed policy only; custom policies granting full access need a separate review. IAM Identity Center (SSO) users are not part of the credential report.

## Project structure

```text
okta-iam-compliance-toolkit/
├── okta_client.py              # read-only Okta API client
├── sample_data.py              # fictional Okta demo data
├── inactive_users_review.py    # Okta access review check
├── mfa_admin_audit.py          # Okta MFA and privileged access check
├── aws_iam_audit.py            # AWS IAM credential and admin check
├── aws_sample_data.py          # fictional AWS demo data
├── docs/
│   └── iam-control-mapping.md  # SOC 2 / ISO 27001 mapping write-up
└── requirements.txt
```
