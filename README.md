# MFA Audit

A single-file Python script that audits Microsoft Entra ID (Azure AD) MFA configuration across 16 check categories. Designed for penetration testers running authorized assessments. All queries are read-only.

## Requirements

- Python 3.8+
- Azure CLI (`az`) authenticated with `az login`
- Graph API permissions: `User.Read.All`, `Policy.Read.All`, `UserAuthenticationMethod.Read.All`, `AuditLog.Read.All`, `Directory.Read.All`

## Usage

```bash
az login
python3 mfa_audit.py
```

### Options

| Flag | Description |
|------|-------------|
| `-v, --verbose` | Show per-account detail and evidence on screen |
| `-o, --output-dir` | Directory for output files (default: current directory) |
| `--skip-signins` | Skip sign-in log analysis (Section 16) if you lack AuditLog.Read.All |
| `--no-color` | Disable colored terminal output |

## What It Checks

1. Security Defaults (tenant-wide MFA toggle)
2. User MFA registration status
3. Legacy per-user MFA state (enabled/enforced/disabled)
4. Tenant authentication methods policy
5. Authenticator app push settings (number matching)
6. MFA enforcement rules (Conditional Access policies)
7. Trusted networks that bypass MFA (named locations)
8. Legacy protocol blocking (POP, IMAP, SMTP)
9. Administrator MFA method strength
10. Risk-based Conditional Access triggers
11. Session timeout and sign-in frequency
12. Cross-tenant access and guest MFA trust (B2B)
13. Emergency access (break-glass) account detection
14. Temporary Access Pass (TAP) policy
15. Self-service password reset (SSPR) method strength
16. Sign-in log ground truth (actual MFA usage)

A cross-section conclusion compiler chains findings together to show how individual weaknesses combine into larger risks.

## Output

- `mfa_audit_results.csv` with columns: Section, What This Checks, Severity, Finding, Account or Policy, Evidence, Recommendation
- `mfa_audit_report.txt` with full narrative report including section descriptions, evidence, and cross-section conclusions
