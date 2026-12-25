# MFA Audit

A single-file Python script that audits Microsoft Entra ID (Azure AD) MFA configuration across users, admins, Conditional Access policies, cross-tenant trust, and sign-in logs. Designed for penetration testers running authorized assessments.

## Requirements

- Python 3.8+
- Azure CLI (`az`) authenticated with `az login`
- Graph API permissions: `User.Read.All`, `Policy.Read.All`, `UserAuthenticationMethod.Read.All`, `AuditLog.Read.All`

## Usage

```bash
az login
python3 mfa_audit.py
```

### Options

| Flag | Description |
|------|-------------|
| `-v, --verbose` | Show per-account detail on screen |
| `-o, --output-dir` | Directory for output files (default: current directory) |
| `--skip-signins` | Skip the sign-in log check |
| `--no-color` | Disable colored output |

## What It Checks

1. **User MFA Gaps** — members and guests without MFA registered
2. **Conditional Access Policies** — state, exclusions (resolved to UPNs), grant controls, auth strength
3. **Admin MFA Methods** — flags admins with no MFA, weak-only methods (SMS/email/voice), or weak fallbacks
4. **Cross-Tenant Access** — whether inbound B2B guest trust accepts external MFA
5. **Sign-In Logs** — actual authentication methods used in recent logins

A preliminary Security Defaults check runs first to flag when CA policies are overridden.

## Output

- Five CSV files: `mfa_gaps_members.csv`, `guest_accounts.csv`, `ca_policies.csv`, `admin_mfa_methods.csv`, `signin_auth_methods.csv`
- Summary text file: `mfa_audit_summary.txt`
