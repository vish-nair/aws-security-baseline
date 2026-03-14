# AWS Security Baseline

Production-ready Terraform module that enables a full AWS security baseline in one `terraform apply` — with auto-remediation for critical findings.

---

## What It Deploys

| Service | What it does |
|---|---|
| **CloudTrail** | Multi-region audit trail → S3 (7-year retention) + CloudWatch Logs |
| **GuardDuty** | Threat detection with S3, EKS, and malware protection enabled |
| **Security Hub** | Aggregates findings; enables CIS v3.0 and AWS FSBP standards |
| **AWS Config** | Continuous compliance recording + 8 managed rules |
| **Macie** | Weekly S3 PII/sensitive data classification scan |
| **Auto-Remediation** | Lambda that auto-fixes CRITICAL findings in real time |
| **SNS Alerts** | Email notifications for HIGH/CRITICAL findings from all services |

---

## Auto-Remediation

When SecurityHub generates a CRITICAL finding, EventBridge triggers a Lambda that automatically fixes it — and sends an email confirming the action taken.

| Finding Type | Remediation |
|---|---|
| Compromised IAM access key | Disable key + attach deny-all inline policy to user |
| S3 bucket publicly accessible | Enable all 4 Block Public Access settings |
| Security group: unrestricted SSH/RDP | Revoke 0.0.0.0/0 and ::/0 rules on ports 22/3389 |

> Remediation only fires on **CRITICAL** findings. HIGH findings trigger alerts only, so you retain control for decisions that require human judgement.

---

## Architecture

```
┌──────────────────────────────────────────────────────────────────┐
│                         AWS Account                              │
│                                                                  │
│  CloudTrail ──────────────────────► S3 (7yr) + CloudWatch Logs  │
│                                                                  │
│  GuardDuty ──┐                                                   │
│  SecurityHub ├──► EventBridge ──► SNS ──► Email Alerts          │
│  Macie ──────┘         │                                         │
│                        └──► Lambda (CRITICAL only)              │
│                               ├── Quarantine IAM key            │
│  AWS Config ──► Config Rules  ├── Block S3 public access        │
│  (8 managed rules)            └── Revoke SG SSH/RDP rules       │
└──────────────────────────────────────────────────────────────────┘
```

---

## Config Rules

| Rule | What it checks |
|---|---|
| `ebs-volume-encryption-enabled` | All EBS volumes are encrypted |
| `rds-storage-encrypted` | All RDS instances use storage encryption |
| `s3-account-level-public-access-blocks` | S3 account-level public access is blocked |
| `root-account-mfa-enabled` | Root account has MFA enabled |
| `iam-password-policy` | Password policy: 14+ chars, rotation, complexity |
| `required-tags` | Resources have Environment, ManagedBy, Project tags |
| `cloudtrail-enabled` | CloudTrail is active and logging |
| `guardduty-enabled-centralized` | GuardDuty is enabled |

---

## Project Structure

```
aws-security-baseline/
├── terraform/
│   ├── main.tf                      # Root module
│   ├── variables.tf
│   ├── outputs.tf
│   ├── versions.tf
│   └── modules/
│       ├── cloudtrail/              # Audit logging
│       ├── guardduty/               # Threat detection
│       ├── securityhub/             # Finding aggregation (CIS + FSBP)
│       ├── config/                  # Compliance recording + rules
│       ├── macie/                   # PII detection
│       └── remediation/             # Auto-remediation Lambda
├── functions/
│   └── remediation/
│       ├── handler.py               # Lambda entry point + routing
│       └── remediations/
│           ├── iam_key_quarantine.py
│           ├── s3_public_block.py
│           └── sg_revoke_ssh.py
├── .github/workflows/
│   └── terraform.yml                # Plan on PR, apply on merge
└── README.md
```

---

## Deployment

### Prerequisites

- AWS account
- Terraform ≥ 1.5
- GitHub repository with OIDC configured for AWS

### 1 — Configure GitHub Secrets

| Secret | Value |
|---|---|
| `AWS_DEPLOY_ROLE_ARN` | IAM role ARN with OIDC trust for GitHub Actions |
| `TF_STATE_BUCKET` | S3 bucket for Terraform remote state |
| `TF_LOCK_TABLE` | DynamoDB table for state locking |
| `ALERT_EMAIL` | Email address for security notifications |

### 2 — Deploy

```bash
cd terraform
cp terraform.tfvars.example terraform.tfvars
# Edit terraform.tfvars

terraform init \
  -backend-config="bucket=YOUR_TFSTATE_BUCKET" \
  -backend-config="key=aws-security-baseline/terraform.tfstate" \
  -backend-config="region=us-east-1" \
  -backend-config="dynamodb_table=YOUR_LOCK_TABLE"

terraform plan -var="alert_email=you@example.com"
terraform apply -var="alert_email=you@example.com"
```

Or push to `main` — GitHub Actions handles it with an approval gate.

### 3 — Confirm email subscription

After apply, AWS sends a confirmation email to your `alert_email`. Click **Confirm subscription** to start receiving alerts.

---

## Configuration

| Variable | Default | Description |
|---|---|---|
| `aws_region` | `us-east-1` | AWS region |
| `alert_email` | — | Email for security alerts |
| `enable_macie` | `true` | Enable Macie PII scanning |
| `enable_auto_remediation` | `true` | Deploy auto-remediation Lambda |
| `required_tags` | `["Environment", "ManagedBy", "Project"]` | Tags enforced by Config rule |
| `config_delivery_frequency` | `TwentyFour_Hours` | Config snapshot frequency |
| `cloudtrail_log_retention_days` | `365` | CloudWatch log retention |

---

## CI/CD

**On Pull Request** → `terraform plan` runs and posts the diff as a PR comment.

**On merge to `main`** → `terraform apply` runs with a **production** environment approval gate in GitHub.

---

## Tech Stack

| Layer | Technology |
|---|---|
| Threat Detection | AWS GuardDuty (S3 + EKS + Malware protection) |
| Finding Aggregation | AWS Security Hub (CIS v3.0 + FSBP) |
| PII Detection | Amazon Macie |
| Compliance | AWS Config (8 managed rules) |
| Audit Logging | AWS CloudTrail (multi-region) |
| Auto-Remediation | Python 3.12 Lambda + EventBridge |
| Alerting | SNS → Email |
| IaC | Terraform ≥ 1.5 |
| CI/CD | GitHub Actions + OIDC |
