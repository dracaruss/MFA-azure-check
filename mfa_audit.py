#!/usr/bin/env python3
"""
mfa_audit.py  —  Entra ID MFA Configuration Auditor
Author: Russell

Comprehensive MFA audit across 16 check categories.
Requires: Azure CLI logged in with appropriate Graph API permissions.
Outputs: single CSV + single TXT report.
"""

VERSION = "1.4.0"

import subprocess, json, sys, os, csv, argparse, re
from datetime import datetime, timezone
from collections import defaultdict

# ───────────────────────────────────────────────────────────────
# Color helpers
# ───────────────────────────────────────────────────────────────
class C:
    _on = True
    RED = "\033[91m"; YEL = "\033[93m"; GRN = "\033[92m"
    CYN = "\033[96m"; MAG = "\033[95m"; BLD = "\033[1m"
    RST = "\033[0m"
    @classmethod
    def off(cls):
        for a in ("RED","YEL","GRN","CYN","MAG","BLD","RST"):
            setattr(cls, a, "")
        cls._on = False

def sev_color(s):
    return {
        "CRITICAL": C.RED, "HIGH": C.RED, "MEDIUM": C.YEL,
        "LOW": C.CYN, "INFO": C.GRN
    }.get(s, "")

# ───────────────────────────────────────────────────────────────
# Section metadata  (number → (title, one-liner, api endpoint))
# ───────────────────────────────────────────────────────────────
SECTIONS = {
    1:  ("SECURITY DEFAULTS (TENANT-WIDE MFA TOGGLE)",
         "Checks whether the tenant has Security Defaults turned on, which forces MFA for every user and overrides all other MFA settings.",
         "GET /policies/identitySecurityDefaultsEnforcementPolicy"),
    2:  ("USER MFA REGISTRATION STATUS",
         "Pulls every user's MFA registration status to find accounts that have zero MFA methods enrolled.",
         "GET /reports/authenticationMethods/userRegistrationDetails"),
    3:  ("LEGACY PER-USER MFA STATE (ENABLED / ENFORCED / DISABLED)",
         "Checks the older per-user MFA setting for each admin account, which can be enabled, enforced, or disabled independently of Conditional Access.",
         "GET /users/{id}/authentication/requirements (beta)"),
    4:  ("TENANT AUTHENTICATION METHODS POLICY",
         "Lists which MFA methods (Authenticator, FIDO2, SMS, email, etc.) the tenant has turned on or off globally.",
         "GET /policies/authenticationMethodsPolicy"),
    5:  ("AUTHENTICATOR APP PUSH SETTINGS (NUMBER MATCHING)",
         "Checks whether the Microsoft Authenticator app requires number matching on push notifications, which prevents MFA push-spam attacks.",
         "GET /policies/authenticationMethodsPolicy/authenticationMethodConfigurations/MicrosoftAuthenticator"),
    6:  ("MFA ENFORCEMENT RULES (CONDITIONAL ACCESS POLICIES)",
         "Pulls every Conditional Access policy and checks which ones require MFA, what users or groups they exclude, and what authentication strength they demand.",
         "GET /identity/conditionalAccess/policies"),
    7:  ("TRUSTED NETWORKS THAT BYPASS MFA (NAMED LOCATIONS)",
         "Lists Named Locations (trusted IP ranges or countries) that Conditional Access policies may use to skip MFA when users connect from those networks.",
         "GET /identity/conditionalAccess/namedLocations"),
    8:  ("LEGACY PROTOCOL BLOCKING (POP, IMAP, SMTP)",
         "Checks whether any Conditional Access policy blocks legacy authentication protocols like POP3, IMAP, and SMTP, which cannot perform MFA.",
         "Analyzed from Conditional Access policies"),
    9:  ("ADMINISTRATOR MFA METHOD STRENGTH",
         "For every account that holds a privileged admin role, lists exactly which MFA methods they have registered and classifies each as strong, medium, or weak.",
         "GET /directoryRoles, /users/{id}/authentication/methods"),
    10: ("RISK-BASED CONDITIONAL ACCESS TRIGGERS",
         "Checks whether any Conditional Access policies trigger MFA based on sign-in risk (suspicious login) or user risk (compromised account).",
         "Analyzed from Conditional Access policies"),
    11: ("SESSION TIMEOUT AND SIGN-IN FREQUENCY",
         "Checks whether Conditional Access policies enforce session timeouts or sign-in frequency limits, which force users to re-authenticate periodically.",
         "Analyzed from Conditional Access policies"),
    12: ("CROSS-TENANT ACCESS AND GUEST MFA TRUST (B2B)",
         "Checks whether the tenant trusts MFA claims from external organizations for guest users, which means guests may never be challenged for MFA by this tenant.",
         "GET /policies/crossTenantAccessPolicy/default"),
    13: ("EMERGENCY ACCESS (BREAK-GLASS) ACCOUNT DETECTION",
         "Identifies any accounts that are excluded from every MFA-enforcing Conditional Access policy, which makes them break-glass accounts or policy gaps.",
         "Cross-referenced from CA policies and user list"),
    14: ("TEMPORARY ACCESS PASS (TAP) POLICY",
         "Checks whether Temporary Access Passes are enabled, how long they last, and whether they can be reused, since TAPs bypass normal MFA.",
         "GET /policies/authenticationMethodsPolicy/authenticationMethodConfigurations/TemporaryAccessPass"),
    15: ("SELF-SERVICE PASSWORD RESET (SSPR) METHOD STRENGTH",
         "Checks SSPR settings to see how many methods are required and whether weak methods like security questions or SMS are allowed for password resets.",
         "GET /policies/authenticationMethodsPolicy (SSPR section)"),
    16: ("SIGN-IN LOG GROUND TRUTH (ACTUAL MFA USAGE)",
         "Pulls recent sign-in logs to see what authentication methods users actually used, so you can compare policy intent against real-world behavior.",
         "GET /beta/auditLogs/signIns"),
}

# ───────────────────────────────────────────────────────────────
# Graph API helpers
# ───────────────────────────────────────────────────────────────
def graph(endpoint, verbose=False, max_pages=50):
    url = endpoint if endpoint.startswith("http") else f"https://graph.microsoft.com/v1.0{endpoint}"
    results = []
    page = 0
    while url:
        page += 1
        if page > max_pages:
            print(f"  {C.YEL}Reached {max_pages}-page cap, stopping pagination.{C.RST}")
            break
        if verbose:
            print(f"  {C.CYN}GET{C.RST} (page {page}) {url}")
        elif page > 1:
            print(f"  ... page {page} ({len(results)} records so far)", end="\r")
        try:
            r = subprocess.run(
                ["az", "rest", "--method", "GET", "--url", url,
                 "--headers", "ConsistencyLevel=eventual"],
                capture_output=True, text=True, timeout=60
            )
            if r.returncode != 0:
                err = r.stderr.strip()
                short = err[:200] if err else "unknown error"
                print(f"  {C.YEL}Warning: API call failed{C.RST} ({short})")
                return results if results else None
            data = json.loads(r.stdout)
        except Exception as e:
            print(f"  {C.YEL}Error:{C.RST} {e}")
            return results if results else None
        if "value" in data:
            results.extend(data["value"])
            url = data.get("@odata.nextLink")
        else:
            return data  # single-object response
    if page > 1:
        print(f"  ... {len(results)} records collected across {page} pages.          ")
    return results

def graph_beta(endpoint, verbose=False):
    url = f"https://graph.microsoft.com/beta{endpoint}"
    if verbose:
        print(f"  {C.CYN}GET (beta){C.RST} {url}")
    try:
        r = subprocess.run(
            ["az", "rest", "--method", "GET", "--url", url],
            capture_output=True, text=True, timeout=30
        )
        if r.returncode != 0:
            err = r.stderr.strip()
            if verbose:
                print(f"  {C.YEL}Beta fallback failed:{C.RST} {err[:200]}")
            return None
        data = json.loads(r.stdout)
        if "value" in data:
            return data["value"]
        return data
    except Exception as e:
        if verbose:
            print(f"  {C.YEL}Beta error:{C.RST} {e}")
        return None

# ───────────────────────────────────────────────────────────────
# Method strength classification
# ───────────────────────────────────────────────────────────────
METHOD_MAP = {
    "#microsoft.graph.fido2AuthenticationMethod":          ("FIDO2 Security Key",    "STRONG"),
    "#microsoft.graph.windowsHelloForBusinessAuthenticationMethod": ("Windows Hello", "STRONG"),
    "#microsoft.graph.microsoftAuthenticatorAuthenticationMethod":  ("Authenticator App", "MEDIUM"),
    "#microsoft.graph.softwareOathAuthenticationMethod":   ("TOTP App",              "MEDIUM"),
    "#microsoft.graph.phoneAuthenticationMethod":          ("SMS / Voice Call",      "WEAK"),
    "#microsoft.graph.emailAuthenticationMethod":          ("Email OTP",             "WEAK"),
    "#microsoft.graph.temporaryAccessPassAuthenticationMethod": ("Temporary Access Pass", "WEAK"),
    "#microsoft.graph.passwordAuthenticationMethod":       ("Password Only",         "NONE"),
}

def classify_method(odata_type):
    return METHOD_MAP.get(odata_type, (odata_type.split(".")[-1], "UNKNOWN"))

# ───────────────────────────────────────────────────────────────
# Finding data class
# ───────────────────────────────────────────────────────────────
class Finding:
    def __init__(self, sec, sev, finding, target="", evidence="", rec=""):
        self.sec = sec
        self.sev = sev
        self.finding = finding
        self.target = target
        self.evidence = evidence
        self.rec = rec

# ───────────────────────────────────────────────────────────────
# Phase 1: Collect all data
# ───────────────────────────────────────────────────────────────
def fetch_all(verbose, skip_signins):
    d = {}
    print(f"\n{C.BLD}[ Phase 1 ] Collecting data from Microsoft Graph API ...{C.RST}\n")

    print("  Fetching security defaults policy ...")
    d["sec_defaults"] = graph("/policies/identitySecurityDefaultsEnforcementPolicy", verbose)
    if d["sec_defaults"] is None:
        print(f"  {C.CYN}Retrying via beta endpoint ...{C.RST}")
        d["sec_defaults"] = graph_beta("/policies/identitySecurityDefaultsEnforcementPolicy", verbose)
        if d["sec_defaults"]:
            print(f"  {C.GRN}Retrieved via beta endpoint.{C.RST}")

    print("  Fetching user registration details ...")
    d["reg"] = graph("/reports/authenticationMethods/userRegistrationDetails", verbose)

    print("  Fetching all users ...")
    d["users"] = graph("/users?$select=id,displayName,userPrincipalName,accountEnabled,userType&$top=999", verbose)

    print("  Fetching Conditional Access policies ...")
    d["ca"] = graph("/identity/conditionalAccess/policies", verbose)

    print("  Fetching named locations ...")
    d["locations"] = graph("/identity/conditionalAccess/namedLocations", verbose)

    print("  Fetching authentication methods policy ...")
    d["auth_policy"] = graph("/policies/authenticationMethodsPolicy", verbose)
    if d["auth_policy"] is None:
        print(f"  {C.CYN}Retrying via beta endpoint ...{C.RST}")
        d["auth_policy"] = graph_beta("/policies/authenticationMethodsPolicy", verbose)
        if d["auth_policy"]:
            print(f"  {C.GRN}Retrieved via beta endpoint.{C.RST}")

    print("  Fetching Authenticator configuration ...")
    d["authenticator_cfg"] = graph("/policies/authenticationMethodsPolicy/authenticationMethodConfigurations/MicrosoftAuthenticator", verbose)
    if d["authenticator_cfg"] is None:
        print(f"  {C.CYN}Retrying via beta endpoint ...{C.RST}")
        d["authenticator_cfg"] = graph_beta("/policies/authenticationMethodsPolicy/authenticationMethodConfigurations/MicrosoftAuthenticator", verbose)
        if d["authenticator_cfg"]:
            print(f"  {C.GRN}Retrieved via beta endpoint.{C.RST}")

    print("  Fetching Temporary Access Pass configuration ...")
    d["tap_cfg"] = graph("/policies/authenticationMethodsPolicy/authenticationMethodConfigurations/TemporaryAccessPass", verbose)
    if d["tap_cfg"] is None:
        print(f"  {C.CYN}Retrying via beta endpoint ...{C.RST}")
        d["tap_cfg"] = graph_beta("/policies/authenticationMethodsPolicy/authenticationMethodConfigurations/TemporaryAccessPass", verbose)
        if d["tap_cfg"]:
            print(f"  {C.GRN}Retrieved via beta endpoint.{C.RST}")

    print("  Fetching cross-tenant access policy ...")
    d["cross_tenant"] = graph("/policies/crossTenantAccessPolicy/default", verbose)

    print("  Fetching privileged directory roles ...")
    roles = graph("/directoryRoles?$select=id,displayName", verbose) or []
    admin_ids = {}  # user_id -> set of role names
    for role in roles:
        members = graph(f"/directoryRoles/{role['id']}/members?$select=id,displayName,userPrincipalName", verbose) or []
        for m in members:
            uid = m.get("id","")
            admin_ids.setdefault(uid, {"name": m.get("displayName",""), "upn": m.get("userPrincipalName",""), "roles": set()})
            admin_ids[uid]["roles"].add(role.get("displayName",""))
    d["admin_ids"] = admin_ids

    # Admin auth methods
    print(f"  Fetching MFA methods for {len(admin_ids)} admin accounts ...")
    admin_methods = {}
    admin_methods_failed = set()
    for uid, info in admin_ids.items():
        methods = graph(f"/users/{uid}/authentication/methods", verbose)
        if methods is None:
            admin_methods_failed.add(uid)
            admin_methods[uid] = []
        else:
            admin_methods[uid] = methods if isinstance(methods, list) else []
    d["admin_methods"] = admin_methods
    d["admin_methods_failed"] = admin_methods_failed

    # Per-user MFA state (beta) for admins only
    print("  Checking per-user MFA state for admin accounts (beta endpoint) ...")
    per_user = {}
    for uid, info in admin_ids.items():
        result = graph_beta(f"/users/{uid}/authentication/requirements", verbose)
        if result and isinstance(result, dict):
            per_user[uid] = result.get("perUserMfaState", "unknown")
        else:
            per_user[uid] = "unavailable"
    d["per_user_mfa"] = per_user

    # Sign-in logs
    if skip_signins:
        print("  Skipping sign-in logs (--skip-signins flag) ...")
        d["signins"] = []
    else:
        print("  Fetching recent sign-in logs (this may take a moment) ...")
        # Use the beta endpoint for sign-in logs because v1.0 strips MFA-related fields
        # (authenticationRequirement, authenticationDetails, appliedConditionalAccessPolicies)
        d["signins"] = graph("https://graph.microsoft.com/beta/auditLogs/signIns?$top=500&$orderby=createdDateTime desc", verbose, max_pages=10) or []
        print(f"  Retrieved {len(d['signins'])} sign-in log entries.")

    print(f"\n{C.BLD}[ Phase 1 complete ]{C.RST}\n")
    return d

# ───────────────────────────────────────────────────────────────
# Phase 2: Analysis functions (a01 through a16)
# ───────────────────────────────────────────────────────────────

def a01_security_defaults(d):
    findings = []
    sd = d.get("sec_defaults")
    if sd is None:
        findings.append(Finding(1, "INFO", "Could not retrieve Security Defaults policy.", evidence="API call returned no data."))
        return findings
    enabled = sd.get("isEnabled", False)
    if enabled:
        findings.append(Finding(1, "INFO", "Security Defaults are ON. MFA is enforced for all users tenant-wide. This overrides Conditional Access policies.",
                                evidence=f"isEnabled = {enabled}"))
    else:
        findings.append(Finding(1, "MEDIUM", "Security Defaults are OFF. MFA enforcement depends entirely on Conditional Access policies and per-user settings.",
                                evidence=f"isEnabled = {enabled}",
                                rec="If Conditional Access does not adequately cover all users, enable Security Defaults. "
                                    "Portal: Entra admin center > Identity > Overview > Properties > Manage Security Defaults, toggle to Enabled. "
                                    "CLI verify: az rest --method GET --url 'https://graph.microsoft.com/v1.0/policies/identitySecurityDefaultsEnforcementPolicy'"))
    return findings

def a02_user_registration(d):
    findings = []
    reg = d.get("reg")
    if not reg:
        findings.append(Finding(2, "INFO", "Could not retrieve user registration details.", evidence="API returned no data."))
        return findings
    no_mfa = [u for u in reg if not u.get("isMfaRegistered", False)]
    registered = [u for u in reg if u.get("isMfaRegistered", False)]
    findings.append(Finding(2, "INFO", f"{len(registered)} out of {len(reg)} users have at least one MFA method registered.",
                            evidence=f"Total users checked: {len(reg)}"))
    if no_mfa:
        sev = "CRITICAL" if len(no_mfa) > 10 else "HIGH"
        all_upns = "; ".join(u.get("userPrincipalName","?") for u in no_mfa)
        findings.append(Finding(2, sev,
                                f"{len(no_mfa)} user(s) have NO MFA methods registered at all. These accounts rely on password only.",
                                target=all_upns,
                                evidence=f"Graph API endpoint /reports/authenticationMethods/userRegistrationDetails shows "
                                        f"isMfaRegistered = false for {len(no_mfa)} of {len(reg)} accounts",
                                rec="Create a Conditional Access policy requiring MFA for all users, then direct each unregistered "
                                    "user to https://aka.ms/mfasetup to enroll. "
                                    "Portal: search 'Conditional Access' in the Entra admin center, then Policies > New Policy, "
                                    "set target to All Users and Grant to Require multifactor authentication. "
                                    "CLI verify: az rest --method GET --url "
                                    "'https://graph.microsoft.com/v1.0/reports/authenticationMethods/userRegistrationDetails?$filter=isMfaRegistered eq false'"))
    return findings

def a03_per_user_mfa(d):
    findings = []
    per_user = d.get("per_user_mfa", {})
    admin_ids = d.get("admin_ids", {})
    if not per_user:
        findings.append(Finding(3, "INFO", "Could not check per-user MFA state (beta endpoint may be unavailable).", evidence="No data returned."))
        return findings
    disabled = []
    for uid, state in per_user.items():
        if state in ("disabled", "unknown", "unavailable"):
            info = admin_ids.get(uid, {})
            disabled.append(f"{info.get('upn','?')} (state: {state})")
    if disabled:
        findings.append(Finding(3, "MEDIUM",
                                f"{len(disabled)} admin account(s) have per-user MFA set to disabled or unknown. "
                                f"In most modern tenants this is expected because Conditional Access policies handle MFA enforcement instead. "
                                f"This is only a concern if Conditional Access does not cover these accounts.",
                                target="; ".join(disabled),
                                evidence=f"Graph API beta endpoint /users/{{id}}/authentication/requirements shows "
                                        f"perUserMfaState != enforced for {len(disabled)} admin account(s)",
                                rec="Verify that Conditional Access policies require MFA for these admin accounts. If CA policies "
                                    "cover them, per-user MFA being disabled is expected and not a risk. "
                                    "Portal: search 'Conditional Access' in the Entra admin center, then review each MFA policy's "
                                    "target users and groups. To check per-user MFA state, search 'Per-user MFA' in the admin center. "
                                    "CLI verify: az rest --method GET --url "
                                    "'https://graph.microsoft.com/beta/users/{user-id}/authentication/requirements'"))
    enforced = [uid for uid, s in per_user.items() if s == "enforced"]
    if enforced:
        findings.append(Finding(3, "INFO", f"{len(enforced)} admin account(s) have per-user MFA explicitly enforced.", evidence="perUserMfaState = enforced"))
    return findings

def a04_auth_methods_policy(d):
    findings = []
    pol = d.get("auth_policy")
    if pol is None:
        findings.append(Finding(4, "INFO", "Could not retrieve authentication methods policy.", evidence="API returned no data."))
        return findings
    configs = pol.get("authenticationMethodConfigurations", [])
    enabled_methods = []
    weak_enabled = []
    for m in configs:
        mid = m.get("id", "")
        state = m.get("state", "disabled")
        if state == "enabled":
            enabled_methods.append(mid)
            if mid.lower() in ("sms", "email", "voice"):
                weak_enabled.append(mid)
    findings.append(Finding(4, "INFO", f"The tenant has {len(enabled_methods)} authentication methods enabled globally.",
                            evidence=", ".join(enabled_methods) if enabled_methods else "None"))
    if weak_enabled:
        findings.append(Finding(4, "MEDIUM",
                                f"Weak authentication methods are enabled tenant-wide: {', '.join(weak_enabled)}. These can be intercepted via SIM-swap or email compromise.",
                                evidence=f"Graph API endpoint /policies/authenticationMethodsPolicy shows "
                                        f"state = enabled for {', '.join(weak_enabled)}",
                                rec="Disable SMS, email, and voice authentication methods, or restrict them to non-admin users. "
                                    "Portal: search 'Authentication methods' in the Entra admin center, select each weak method "
                                    "(SMS, Email, Voice), and set Enable to No or limit the target group to exclude admins. "
                                    "CLI verify: az rest --method GET --url "
                                    "'https://graph.microsoft.com/v1.0/policies/authenticationMethodsPolicy'"))
    return findings

def a05_authenticator_push(d):
    findings = []
    cfg = d.get("authenticator_cfg")
    if cfg is None:
        findings.append(Finding(5, "INFO", "Could not retrieve Authenticator app configuration.", evidence="API returned no data."))
        return findings
    fc = cfg.get("featureSettings", {})
    nm = fc.get("numberMatchingRequiredState", fc.get("displayAppInformationRequiredState", {}))
    state = nm.get("state", "default") if isinstance(nm, dict) else "unknown"
    if state in ("enabled", "default"):
        findings.append(Finding(5, "INFO", "Number matching is enabled for Authenticator push notifications. This mitigates MFA push-spam (fatigue) attacks.",
                                evidence=f"numberMatchingRequiredState = {state}"))
    else:
        findings.append(Finding(5, "HIGH",
                                "Number matching is NOT enabled for Authenticator push notifications. Users are vulnerable to MFA push-spam (fatigue) attacks where an attacker repeatedly triggers push prompts until the user approves.",
                                evidence=f"numberMatchingRequiredState = {state}",
                                rec="Enable number matching to prevent MFA push-spam (fatigue) attacks. "
                                    "Portal: search 'Microsoft Authenticator' in the Entra admin center, open the Configure tab, "
                                    "and set Require number matching to Enabled. "
                                    "CLI verify: az rest --method GET --url "
                                    "'https://graph.microsoft.com/v1.0/policies/authenticationMethodsPolicy/authenticationMethodConfigurations/MicrosoftAuthenticator'"))
    return findings

def a06_conditional_access(d):
    findings = []
    ca = d.get("ca")
    if ca is None:
        findings.append(Finding(6, "INFO", "Could not retrieve Conditional Access policies.", evidence="API returned no data."))
        return findings
    if not ca:
        findings.append(Finding(6, "CRITICAL", "No Conditional Access policies exist in this tenant. There are no policy-based MFA rules at all.",
                                evidence="Zero policies returned",
                                rec="Create Conditional Access policies to enforce MFA for all users, especially administrators. "
                                    "Portal: search 'Conditional Access' in the Entra admin center, then Policies > New Policy. "
                                    "Set Users to All Users, Grant to Require multifactor authentication, and Enable policy to On. "
                                    "CLI verify: az rest --method GET --url "
                                    "'https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies'"))
        return findings
    mfa_policies = []
    report_only = []
    for p in ca:
        state = p.get("state", "disabled")
        if state == "enabledForReportingButNotEnforced":
            report_only.append(p.get("displayName", "?"))
        gc = p.get("grantControls") or {}
        builtins = gc.get("builtInControls", [])
        auth_strength = gc.get("authenticationStrength", {})
        if "mfa" in builtins or auth_strength:
            if state == "enabled":
                mfa_policies.append(p)
    findings.append(Finding(6, "INFO", f"{len(ca)} total Conditional Access policies found. {len(mfa_policies)} are enabled and require MFA.",
                            evidence=f"Policies: {len(ca)} total, {len(mfa_policies)} enforce MFA"))
    if not mfa_policies:
        findings.append(Finding(6, "CRITICAL", "No enabled Conditional Access policy requires MFA. Users may not be prompted for MFA under any condition.",
                                evidence="Zero enabled policies with 'mfa' in builtInControls or authenticationStrength",
                                rec="Create and enable at least one Conditional Access policy requiring MFA for all users. "
                                    "Portal: search 'Conditional Access' in the Entra admin center, then Policies > New Policy. "
                                    "Set Users to All Users, Grant to Require multifactor authentication, and Enable policy to On. "
                                    "CLI verify: az rest --method GET --url "
                                    "'https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies'"))
    if report_only:
        findings.append(Finding(6, "MEDIUM", f"{len(report_only)} policy/policies are in report-only mode (audit but not enforcing). These do not actually block or challenge users.",
                                target=", ".join(report_only),
                                evidence="state = enabledForReportingButNotEnforced",
                                rec="Switch report-only policies to enabled after validation. "
                                    "Portal: search 'Conditional Access' in the Entra admin center, open each report-only policy, "
                                    "and change Enable policy from Report-only to On. "
                                    "CLI: az rest --method PATCH --url "
                                    "'https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies/{policy-id}' "
                                    "--body '{\"state\":\"enabled\"}'"))
    # Check exclusions
    for p in mfa_policies:
        pname = p.get("displayName", "?")
        exc_users = (p.get("conditions",{}).get("users",{}).get("excludeUsers") or [])
        exc_groups = (p.get("conditions",{}).get("users",{}).get("excludeGroups") or [])
        exc_roles = (p.get("conditions",{}).get("users",{}).get("excludeRoles") or [])
        total_exc = len(exc_users) + len(exc_groups) + len(exc_roles)
        if total_exc > 0:
            findings.append(Finding(6, "HIGH",
                                    f"MFA policy '{pname}' has {total_exc} exclusion(s). Excluded accounts or groups are not challenged for MFA by this policy.",
                                    target=pname,
                                    evidence=f"excludeUsers: {len(exc_users)}, excludeGroups: {len(exc_groups)}, excludeRoles: {len(exc_roles)}",
                                    rec="Audit every exclusion and remove unnecessary ones. Ensure any remaining excluded accounts "
                                        "have MFA enforced through a separate policy. "
                                        "Portal: search 'Conditional Access' in the Entra admin center, open this policy, "
                                        "go to Users > Exclude, and review each excluded user, group, and role. "
                                        "CLI verify: az rest --method GET --url "
                                        "'https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies/{policy-id}' "
                                        "and inspect conditions.users.excludeUsers, excludeGroups, and excludeRoles"))
    return findings

def a07_named_locations(d):
    findings = []
    locs = d.get("locations")
    if locs is None:
        findings.append(Finding(7, "INFO", "Could not retrieve named locations.", evidence="API returned no data."))
        return findings
    if not locs:
        findings.append(Finding(7, "INFO", "No named locations (trusted networks) are configured. MFA is not being bypassed based on network location.",
                                evidence="Zero named locations found"))
        return findings
    trusted = [l for l in locs if l.get("isTrusted", False)]
    findings.append(Finding(7, "INFO", f"{len(locs)} named location(s) configured. {len(trusted)} are marked as trusted (may bypass MFA).",
                            evidence=f"Named locations: {len(locs)}, trusted: {len(trusted)}"))
    for l in trusted:
        name = l.get("displayName", "?")
        ip_ranges = l.get("ipRanges", [])
        countries = l.get("countriesAndRegions", [])
        detail = ""
        if ip_ranges:
            detail = f"IP ranges: {', '.join(r.get('cidrAddress','?') for r in ip_ranges[:5])}"
            if len(ip_ranges) > 5:
                detail += f" (+{len(ip_ranges)-5} more)"
        elif countries:
            detail = f"Countries: {', '.join(countries)}"
        findings.append(Finding(7, "MEDIUM",
                                f"Trusted location '{name}' may allow users to skip MFA when connecting from these networks or regions.",
                                target=name, evidence=detail,
                                rec="Verify that these trusted IP ranges and regions are still valid corporate networks. "
                                    "Remove any ranges that are no longer in use. Users connecting from trusted locations may "
                                    "skip MFA, so overly broad ranges weaken MFA coverage. "
                                    "Portal: search 'Named locations' in the Entra admin center, then review each trusted location. "
                                    "CLI verify: az rest --method GET --url "
                                    "'https://graph.microsoft.com/v1.0/identity/conditionalAccess/namedLocations'"))
    return findings

def a08_legacy_auth_blocking(d):
    findings = []
    ca = d.get("ca") or []
    legacy_block_found = False
    for p in ca:
        if p.get("state") != "enabled":
            continue
        conditions = p.get("conditions", {})
        client_apps = conditions.get("clientAppTypes", [])
        if "exchangeActiveSync" in client_apps or "other" in client_apps:
            gc = p.get("grantControls") or {}
            if gc.get("operator") == "OR" and "block" in gc.get("builtInControls", []):
                legacy_block_found = True
                findings.append(Finding(8, "INFO",
                                        f"Policy '{p.get('displayName','?')}' blocks legacy authentication protocols.",
                                        target=p.get("displayName","?"),
                                        evidence=f"clientAppTypes includes legacy types, grantControls = block"))
    if not legacy_block_found:
        findings.append(Finding(8, "HIGH",
                                "No Conditional Access policy blocks legacy authentication protocols (POP3, IMAP, SMTP, Exchange ActiveSync). These protocols cannot perform MFA, so an attacker with a stolen password can bypass MFA entirely.",
                                evidence="No enabled policy with clientAppTypes=[exchangeActiveSync,other] and builtInControls=[block]",
                                rec="Create a Conditional Access policy that blocks legacy authentication for all users. "
                                    "Portal: search 'Conditional Access' in the Entra admin center, then Policies > New Policy. "
                                    "Under Conditions > Client apps, check Exchange ActiveSync clients and Other clients. "
                                    "Set Grant to Block access and Enable policy to On. "
                                    "CLI verify: az rest --method GET --url "
                                    "'https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies' "
                                    "and look for a policy with clientAppTypes containing exchangeActiveSync and builtInControls containing block"))
    return findings

def a09_admin_method_strength(d):
    findings = []
    admin_ids = d.get("admin_ids", {})
    admin_methods = d.get("admin_methods", {})
    admin_methods_failed = d.get("admin_methods_failed", set())
    if not admin_ids:
        findings.append(Finding(9, "INFO", "No privileged admin accounts found.", evidence="directoryRoles returned no members."))
        return findings

    # Report API failures separately so they do not produce false CRITICAL findings
    if admin_methods_failed:
        failed_names = []
        for uid in admin_methods_failed:
            info = admin_ids.get(uid, {})
            failed_names.append(f"{info.get('upn', '?')} (roles: {', '.join(info.get('roles', []))})")
        findings.append(Finding(9, "HIGH",
                                f"Could not read MFA methods for {len(admin_methods_failed)} admin account(s) because the Azure CLI "
                                f"token lacks the required scope for the per-user authentication methods endpoint. "
                                f"These accounts cannot be assessed by this tool. Verify their MFA enrollment manually in the Entra admin center.",
                                target="; ".join(failed_names),
                                evidence="API returned AccessDenied for /users/{id}/authentication/methods. "
                                         "The Azure CLI app registration does not have UserAuthenticationMethod.Read.All "
                                         "scope consented, even though the user role permits access via the portal.",
                                rec="Verify MFA enrollment for these accounts manually. "
                                    "Portal: search 'Users' in the Entra admin center, select each admin account listed above, "
                                    "then go to Authentication methods to see what methods are registered. "
                                    "PowerShell: Connect-MgGraph -Scopes 'UserAuthenticationMethod.Read.All' then "
                                    "Get-MgUserAuthenticationMethod -UserId '{upn}'"))

    weak_admins = []
    no_mfa_admins = []
    for uid, info in admin_ids.items():
        if uid in admin_methods_failed:
            continue  # skip accounts where the API call failed
        methods = admin_methods.get(uid, [])
        classified = []
        for m in methods:
            otype = m.get("@odata.type", "")
            name, strength = classify_method(otype)
            if strength != "NONE":
                classified.append((name, strength))
        strong = [c for c in classified if c[1] == "STRONG"]
        medium = [c for c in classified if c[1] == "MEDIUM"]
        weak = [c for c in classified if c[1] == "WEAK"]
        roles_str = ", ".join(info["roles"])
        if not classified or (not strong and not medium):
            if weak:
                weak_admins.append(f"{info['upn']} (roles: {roles_str}, methods: {', '.join(c[0] for c in weak)})")
            else:
                no_mfa_admins.append(f"{info['upn']} (roles: {roles_str})")
        elif not strong and medium:
            pass  # acceptable but could note
    if no_mfa_admins:
        findings.append(Finding(9, "CRITICAL",
                                f"{len(no_mfa_admins)} admin account(s) have NO MFA methods registered at all. These accounts are protected by password only.",
                                target="; ".join(no_mfa_admins),
                                evidence="No authentication methods other than password found",
                                rec="Immediately enroll these admin accounts in a phishing-resistant MFA method such as "
                                    "FIDO2 security keys or Windows Hello for Business. "
                                    "Portal: search 'Users' in the Entra admin center, select each admin account, "
                                    "go to Authentication methods, and click Add authentication method to register a FIDO2 key "
                                    "or configure Windows Hello. Direct users to https://aka.ms/mfasetup to self-register."))
    if weak_admins:
        findings.append(Finding(9, "HIGH",
                                f"{len(weak_admins)} admin account(s) rely on weak MFA methods only (SMS, email, or voice). These can be bypassed via SIM-swap, email compromise, or social engineering.",
                                target="; ".join(weak_admins),
                                evidence="Only WEAK-strength methods registered",
                                rec="Upgrade these admin accounts from weak MFA methods (SMS, email, voice) to phishing-resistant "
                                    "methods such as FIDO2 security keys or Windows Hello for Business. "
                                    "Portal: search 'Users' in the Entra admin center, select each admin account, "
                                    "go to Authentication methods, remove the weak methods, and add a FIDO2 key. "
                                    "To block weak methods for admins tenant-wide, search 'Authentication methods' in the admin center "
                                    "and restrict SMS, Email, and Voice to exclude admin groups."))
    assessed = len(admin_ids) - len(admin_methods_failed)
    good = assessed - len(no_mfa_admins) - len(weak_admins)
    if good > 0:
        findings.append(Finding(9, "INFO", f"{good} admin account(s) have medium or strong MFA methods registered."))
    return findings

def a10_risk_based_ca(d):
    findings = []
    ca = d.get("ca") or []
    sign_in_risk = False
    user_risk = False
    for p in ca:
        if p.get("state") != "enabled":
            continue
        conds = p.get("conditions", {})
        srl = conds.get("signInRiskLevels", [])
        url = conds.get("userRiskLevels", [])
        if srl:
            sign_in_risk = True
        if url:
            user_risk = True
    if sign_in_risk:
        findings.append(Finding(10, "INFO", "At least one Conditional Access policy triggers based on sign-in risk level (suspicious login detected).",
                                evidence="signInRiskLevels is populated in an enabled policy"))
    else:
        findings.append(Finding(10, "MEDIUM",
                                "No Conditional Access policy uses sign-in risk as a trigger. The tenant does not automatically challenge suspicious logins with MFA.",
                                evidence="No enabled policy has signInRiskLevels set",
                                rec="Create a risk-based Conditional Access policy requiring MFA when sign-in risk is medium or high. "
                                    "Requires Entra ID P2 licensing. "
                                    "Portal: search 'Conditional Access' in the Entra admin center, then Policies > New Policy. "
                                    "Under Conditions > Sign-in risk, check Medium and High. Set Grant to Require multifactor authentication. "
                                    "CLI verify: az rest --method GET --url "
                                    "'https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies' "
                                    "and check for policies with signInRiskLevels populated"))
    if user_risk:
        findings.append(Finding(10, "INFO", "At least one Conditional Access policy triggers based on user risk level (compromised account detected).",
                                evidence="userRiskLevels is populated in an enabled policy"))
    else:
        findings.append(Finding(10, "MEDIUM",
                                "No Conditional Access policy uses user risk as a trigger. Compromised accounts are not automatically forced to change passwords or re-authenticate.",
                                evidence="No enabled policy has userRiskLevels set",
                                rec="Create a risk-based Conditional Access policy requiring a password change when user risk is high. "
                                    "Requires Entra ID P2 licensing. "
                                    "Portal: search 'Conditional Access' in the Entra admin center, then Policies > New Policy. "
                                    "Under Conditions > User risk, check High. Set Grant to Require password change. "
                                    "CLI verify: az rest --method GET --url "
                                    "'https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies' "
                                    "and check for policies with userRiskLevels populated"))
    return findings

def a11_session_controls(d):
    findings = []
    ca = d.get("ca") or []
    freq_found = False
    persist_found = False
    for p in ca:
        if p.get("state") != "enabled":
            continue
        sc = p.get("sessionControls") or {}
        sif = sc.get("signInFrequency") or {}
        pb = sc.get("persistentBrowser") or {}
        if sif.get("isEnabled"):
            freq_found = True
            val = sif.get("value", "?")
            typ = sif.get("type", "?")
            findings.append(Finding(11, "INFO",
                                    f"Policy '{p.get('displayName','?')}' enforces sign-in frequency of {val} {typ}. Users must re-authenticate after this period.",
                                    target=p.get("displayName","?"),
                                    evidence=f"signInFrequency = {val} {typ}"))
        if pb.get("isEnabled"):
            persist_found = True
            mode = pb.get("mode", "?")
            if mode == "always":
                findings.append(Finding(11, "MEDIUM",
                                        f"Policy '{p.get('displayName','?')}' sets persistent browser to 'always', meaning sessions never expire on that browser.",
                                        target=p.get("displayName","?"),
                                        evidence=f"persistentBrowser.mode = always",
                                        rec="Set persistent browser to 'never' for sensitive applications. "
                                            "Portal: search 'Conditional Access' in the Entra admin center, open this policy, "
                                            "go to Session > Persistent browser session, and set it to Never persistent. "
                                            "CLI verify: az rest --method GET --url "
                                            "'https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies/{policy-id}' "
                                            "and check sessionControls.persistentBrowser.mode"))
    if not freq_found:
        findings.append(Finding(11, "LOW",
                                "No Conditional Access policy enforces a sign-in frequency. Users may remain authenticated indefinitely without re-entering MFA.",
                                evidence="No enabled policy has signInFrequency.isEnabled = true",
                                rec="Add sign-in frequency controls to Conditional Access policies targeting admin portals and "
                                    "sensitive applications, so users must re-authenticate periodically. "
                                    "Portal: search 'Conditional Access' in the Entra admin center, edit or create a policy, "
                                    "go to Session > Sign-in frequency, enable it, and set a value such as 4 hours. "
                                    "CLI verify: az rest --method GET --url "
                                    "'https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies' "
                                    "and check sessionControls.signInFrequency for each policy"))
    return findings

def a12_cross_tenant(d):
    findings = []
    ct = d.get("cross_tenant")
    if ct is None:
        findings.append(Finding(12, "INFO", "Could not retrieve cross-tenant access policy.", evidence="API returned no data."))
        return findings
    inbound = ct.get("inboundTrust", {}) or {}
    mfa_trust = inbound.get("isMfaAccepted", False)
    if mfa_trust:
        findings.append(Finding(12, "MEDIUM",
                                "The tenant trusts MFA claims from external organizations for inbound guest access. This means guests who authenticated with MFA in their home tenant will NOT be challenged for MFA again by this tenant.",
                                evidence=f"inboundTrust.isMfaAccepted = {mfa_trust}",
                                rec="Review whether trusting external MFA claims is appropriate for your environment. If the "
                                    "external organization has weak MFA, your tenant inherits that weakness for guest access. "
                                    "Portal: search 'Cross-tenant access' in the Entra admin center, open Default settings, "
                                    "then Inbound access > Trust settings, and review the Trust multifactor authentication "
                                    "from Microsoft Entra tenants setting. "
                                    "CLI verify: az rest --method GET --url "
                                    "'https://graph.microsoft.com/v1.0/policies/crossTenantAccessPolicy/default' "
                                    "and check inboundTrust.isMfaAccepted"))
    else:
        findings.append(Finding(12, "INFO",
                                "The tenant does NOT trust external MFA claims. Guest users will be challenged for MFA by this tenant's policies.",
                                evidence=f"inboundTrust.isMfaAccepted = {mfa_trust}"))
    return findings

def a13_break_glass(d):
    findings = []
    ca = d.get("ca") or []
    users = d.get("users") or []
    if not ca or not users:
        findings.append(Finding(13, "INFO", "Insufficient data to check for break-glass accounts.", evidence="CA policies or user list unavailable."))
        return findings
    mfa_policies = [p for p in ca if p.get("state") == "enabled" and
                    "mfa" in (p.get("grantControls") or {}).get("builtInControls", [])]
    if not mfa_policies:
        findings.append(Finding(13, "INFO", "No MFA-enforcing CA policies to check exclusions against."))
        return findings
    # Find users excluded from ALL mfa policies
    enabled_users = [u for u in users if u.get("accountEnabled", False)]
    excluded_from_all = []
    for u in enabled_users:
        uid = u.get("id", "")
        excluded_count = 0
        for p in mfa_policies:
            exc = (p.get("conditions",{}).get("users",{}).get("excludeUsers") or [])
            if uid in exc:
                excluded_count += 1
        if excluded_count == len(mfa_policies) and len(mfa_policies) > 0:
            excluded_from_all.append(u.get("userPrincipalName", uid))
    if excluded_from_all:
        findings.append(Finding(13, "HIGH",
                                f"{len(excluded_from_all)} account(s) are excluded from ALL MFA-enforcing Conditional Access policies. These are either intentional break-glass accounts or policy gaps.",
                                target="; ".join(excluded_from_all),
                                evidence=f"Excluded from all {len(mfa_policies)} MFA policies",
                                rec="If these are intentional break-glass (emergency access) accounts, store their credentials "
                                    "in a physical safe or secure vault with monitoring alerts for any sign-in activity. "
                                    "If they are not break-glass accounts, remove the exclusions so MFA applies to them. "
                                    "Portal: search 'Conditional Access' in the Entra admin center, open each MFA policy, "
                                    "go to Users > Exclude, and remove the accounts that should not be excluded. "
                                    "CLI verify: az rest --method GET --url "
                                    "'https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies/{policy-id}' "
                                    "and check conditions.users.excludeUsers"))
    else:
        findings.append(Finding(13, "INFO", "No accounts are excluded from all MFA-enforcing CA policies.",
                                evidence=f"Checked {len(enabled_users)} enabled users against {len(mfa_policies)} MFA policies"))
    return findings

def a14_tap_policy(d):
    findings = []
    tap = d.get("tap_cfg")
    if tap is None:
        findings.append(Finding(14, "INFO", "Could not retrieve Temporary Access Pass configuration.", evidence="API returned no data."))
        return findings
    state = tap.get("state", "disabled")
    if state != "enabled":
        findings.append(Finding(14, "INFO", "Temporary Access Pass is disabled.", evidence=f"state = {state}"))
        return findings
    lifetime = tap.get("defaultLifetimeInMinutes", "?")
    max_lifetime = tap.get("maximumLifetimeInMinutes", "?")
    one_time = tap.get("isUsableOnce", True)
    findings.append(Finding(14, "INFO" if one_time else "MEDIUM",
                            f"Temporary Access Pass is enabled. Default lifetime: {lifetime} minutes, max lifetime: {max_lifetime} minutes, single-use only: {one_time}.",
                            evidence=f"state=enabled, defaultLifetime={lifetime}min, maxLifetime={max_lifetime}min, isUsableOnce={one_time}"))
    if not one_time:
        findings.append(Finding(14, "MEDIUM",
                                "Temporary Access Passes can be reused (not single-use). A leaked TAP could be used repeatedly until it expires.",
                                evidence=f"isUsableOnce = {one_time}",
                                rec="Set Temporary Access Pass to single-use so each pass can only be used once. "
                                    "Portal: search 'Temporary Access Pass' in the Entra admin center, open the Configure tab, "
                                    "and set One-time use to Yes. "
                                    "CLI verify: az rest --method GET --url "
                                    "'https://graph.microsoft.com/v1.0/policies/authenticationMethodsPolicy/authenticationMethodConfigurations/TemporaryAccessPass' "
                                    "and check isUsableOnce"))
    if isinstance(max_lifetime, int) and max_lifetime > 480:
        findings.append(Finding(14, "MEDIUM",
                                f"TAP maximum lifetime is {max_lifetime} minutes ({max_lifetime/60:.0f} hours), which is longer than a standard work day.",
                                evidence=f"maximumLifetimeInMinutes = {max_lifetime}",
                                rec="Reduce the Temporary Access Pass maximum lifetime to 480 minutes (8 hours) or less. "
                                    "Portal: search 'Temporary Access Pass' in the Entra admin center, open the Configure tab, "
                                    "and reduce the Maximum lifetime setting. "
                                    "CLI verify: az rest --method GET --url "
                                    "'https://graph.microsoft.com/v1.0/policies/authenticationMethodsPolicy/authenticationMethodConfigurations/TemporaryAccessPass' "
                                    "and check maximumLifetimeInMinutes"))
    return findings

def a15_sspr_methods(d):
    findings = []
    pol = d.get("auth_policy")
    if pol is None:
        findings.append(Finding(15, "INFO", "Could not retrieve authentication methods policy for SSPR analysis.", evidence="No data."))
        return findings
    # SSPR settings are in registrationEnforcement or the methods themselves
    configs = pol.get("authenticationMethodConfigurations", [])
    sspr_weak = []
    for m in configs:
        mid = m.get("id", "").lower()
        state = m.get("state", "disabled")
        if state == "enabled" and mid in ("sms", "email", "voice", "securityquestion"):
            sspr_weak.append(mid)
    if sspr_weak:
        findings.append(Finding(15, "MEDIUM",
                                f"Weak methods that can be used for self-service password reset are enabled: {', '.join(sspr_weak)}. An attacker who compromises a user's phone or email could reset their password.",
                                evidence=f"Enabled weak SSPR methods: {', '.join(sspr_weak)}",
                                rec="Disable weak self-service password reset methods (security questions, SMS, email, voice) "
                                    "and restrict SSPR to Authenticator app or FIDO2 keys. "
                                    "Portal: search 'Password reset' in the Entra admin center, then Authentication methods, "
                                    "and deselect Security Questions, Mobile phone, and Email. "
                                    "To disable weak methods tenant-wide: search 'Authentication methods' in the admin center "
                                    "and set SMS, Email, and Voice to Disabled. "
                                    "CLI verify: az rest --method GET --url "
                                    "'https://graph.microsoft.com/v1.0/policies/authenticationMethodsPolicy'"))
    else:
        findings.append(Finding(15, "INFO", "No obviously weak SSPR methods (SMS, email, voice, security questions) are enabled.",
                                evidence="Checked authenticationMethodConfigurations"))
    return findings

def _detect_mfa_method(s):
    """Determine if a sign-in used MFA using multiple detection strategies.
    Returns (used_mfa: bool, method_name: str or None, detection_source: str)."""

    # Strategy 1: authenticationRequirement (best field, not always populated)
    auth_req = (s.get("authenticationRequirement") or "").lower()
    if auth_req == "multifactorauthentication":
        # Try to find which method was used
        for ad in (s.get("authenticationDetails") or []):
            am = ad.get("authenticationMethod", "")
            if am and am.lower() not in ("password", "previously satisfied", ""):
                return True, am, "authenticationRequirement"
        return True, None, "authenticationRequirement"
    if auth_req == "singlefactorauthentication":
        return False, None, "authenticationRequirement"

    # Strategy 2: Conditional Access policy results (most reliable fallback)
    for pol in (s.get("appliedConditionalAccessPolicies") or []):
        result = (pol.get("result") or "").lower()
        enforced = pol.get("enforcedGrantControls") or []
        if result == "success" and any("mfa" in g.lower() for g in enforced):
            return True, f"CA policy: {pol.get('displayName', '?')}", "conditionalAccessPolicy"

    # Strategy 3: authenticationDetails array
    for ad in (s.get("authenticationDetails") or []):
        am = (ad.get("authenticationMethod") or "").lower()
        succeeded = (ad.get("succeeded") is True) or (ad.get("authenticationStepResultDetail") or "").lower() == "mfa completed in azure ad"
        if am and am not in ("password", "previously satisfied", "", "federated") and succeeded:
            return True, ad.get("authenticationMethod", am), "authenticationDetails"

    # Strategy 4: mfaDetail (deprecated but sometimes still populated)
    mfa_detail = s.get("mfaDetail") or {}
    auth_method = mfa_detail.get("authMethod", "")
    if auth_method and auth_method.lower() not in ("", "password"):
        return True, auth_method, "mfaDetail"

    return False, None, "none"


def a16_signin_ground_truth(d):
    findings = []
    signins = d.get("signins") or []
    if not signins:
        findings.append(Finding(16, "INFO", "No sign-in logs available to analyze (skipped or no data returned).", evidence="Zero sign-in records."))
        return findings
    # Only count successful interactive sign-ins
    successful = [s for s in signins if (s.get("status") or {}).get("errorCode", -1) == 0]
    if not successful:
        findings.append(Finding(16, "INFO", f"{len(signins)} sign-in log entries found but none were successful (errorCode = 0).",
                                evidence=f"Total entries: {len(signins)}, successful: 0"))
        return findings
    total = len(successful)

    # Diagnostic: check which auth fields are actually populated in first 20 entries
    sample_size = min(20, total)
    sample = successful[:sample_size]
    has_auth_req = sum(1 for s in sample if s.get("authenticationRequirement"))
    has_ca_policies = sum(1 for s in sample if s.get("appliedConditionalAccessPolicies"))
    has_auth_details = sum(1 for s in sample if s.get("authenticationDetails"))
    has_mfa_detail = sum(1 for s in sample if (s.get("mfaDetail") or {}).get("authMethod"))
    diag_parts = []
    if has_auth_req: diag_parts.append(f"authenticationRequirement: {has_auth_req}/{sample_size}")
    if has_ca_policies: diag_parts.append(f"appliedConditionalAccessPolicies: {has_ca_policies}/{sample_size}")
    if has_auth_details: diag_parts.append(f"authenticationDetails: {has_auth_details}/{sample_size}")
    if has_mfa_detail: diag_parts.append(f"mfaDetail: {has_mfa_detail}/{sample_size}")
    if not diag_parts: diag_parts.append("NONE of the standard MFA indicator fields are populated")
    diag_str = "; ".join(diag_parts)

    # Also capture the raw authenticationRequirement values to debug unexpected values
    raw_auth_req_vals = defaultdict(int)
    for s in sample:
        val = s.get("authenticationRequirement")
        raw_auth_req_vals[str(val)] += 1

    # Check if ANY MFA indicator field is populated at all
    any_mfa_field_populated = (has_auth_req + has_ca_policies + has_auth_details + has_mfa_detail) > 0

    findings.append(Finding(16, "INFO",
                            f"Sign-in log field availability (sampled {sample_size} entries): {diag_str}.",
                            evidence=f"Raw authenticationRequirement values in sample: {dict(raw_auth_req_vals)}"))

    # If NONE of the MFA indicator fields are populated, we cannot determine MFA usage.
    # Report the data gap instead of producing a false "100% password-only" finding.
    if not any_mfa_field_populated:
        findings.append(Finding(16, "HIGH",
                                f"Cannot determine actual MFA usage from sign-in logs. "
                                f"The Graph API returned {total} successful sign-in entries, but NONE of the four "
                                f"MFA indicator fields (authenticationRequirement, appliedConditionalAccessPolicies, "
                                f"authenticationDetails, mfaDetail) contain data. This is a permissions or licensing gap, "
                                f"not proof that MFA is absent.",
                                evidence=f"Sampled {sample_size} entries. Fields populated: "
                                         f"authenticationRequirement={has_auth_req}, "
                                         f"appliedConditionalAccessPolicies={has_ca_policies}, "
                                         f"authenticationDetails={has_auth_details}, "
                                         f"mfaDetail={has_mfa_detail}. All zero.",
                                rec="Verify that the account running this audit has the AuditLog.Read.All permission "
                                    "granted (not just the role, but the actual Graph API permission consented for the "
                                    "Azure CLI app registration). Also confirm the tenant has Azure AD P1 or P2 licensing, "
                                    "which is required for detailed sign-in log fields. Run: az account show to check "
                                    "the current session. If permissions are correct, try re-running az login with "
                                    "--scope https://graph.microsoft.com/.default to force a fresh token."))
        # Still check for legacy protocols (clientAppUsed is a basic field, usually populated)
        legacy_logins = 0
        legacy_users = set()
        for s in successful:
            client_app = (s.get("clientAppUsed") or "").lower()
            if client_app in ("exchange activesync", "other clients", "authenticated smtp",
                              "pop", "imap", "exchange online powershell"):
                legacy_logins += 1
                legacy_users.add(s.get("userPrincipalName", "unknown"))
        if legacy_logins > 0:
            legacy_list = "; ".join(sorted(legacy_users))
            findings.append(Finding(16, "HIGH",
                                    f"{legacy_logins} sign-in(s) used legacy protocols (POP, IMAP, SMTP, etc.) which cannot perform MFA.",
                                    target=legacy_list,
                                    evidence=f"clientAppUsed matched a legacy protocol for {legacy_logins} sign-ins from {len(legacy_users)} account(s).",
                                    rec="Block legacy authentication protocols via Conditional Access. "
                                        "Portal: search 'Conditional Access' in the Entra admin center, then Policies > New Policy. "
                                        "Under Conditions > Client apps, check Exchange ActiveSync clients and Other clients. "
                                        "Set Grant to Block access and Enable policy to On."))
        return findings

    # MFA indicator fields ARE populated -- proceed with full analysis
    mfa_logins = 0
    single_factor_logins = 0
    single_factor_users = defaultdict(int)
    mfa_users = defaultdict(int)
    methods_used = defaultdict(int)
    detection_sources = defaultdict(int)
    legacy_logins = 0
    legacy_users = set()

    for s in successful:
        upn = s.get("userPrincipalName", "unknown")
        used_mfa, method, source = _detect_mfa_method(s)
        detection_sources[source] += 1
        if used_mfa:
            mfa_logins += 1
            mfa_users[upn] += 1
            if method:
                methods_used[method] += 1
        else:
            single_factor_logins += 1
            single_factor_users[upn] += 1
        # Legacy protocol check
        client_app = (s.get("clientAppUsed") or "").lower()
        if client_app in ("exchange activesync", "other clients", "authenticated smtp",
                          "pop", "imap", "exchange online powershell"):
            legacy_logins += 1
            legacy_users.add(upn)

    # Report detection method used
    source_str = ", ".join(f"{src}: {cnt}" for src, cnt in sorted(detection_sources.items(), key=lambda x: -x[1]))
    findings.append(Finding(16, "INFO",
                            f"Analyzed {total} successful sign-in log entries. {mfa_logins} used MFA, {single_factor_logins} used single-factor (password only).",
                            evidence=f"Detection sources used: {source_str}. "
                                     f"MFA methods observed: {dict(methods_used) if methods_used else 'none'}."))

    if single_factor_logins > 0:
        pct = (single_factor_logins / total) * 100
        sev = "CRITICAL" if pct > 50 else "HIGH" if pct > 20 else "MEDIUM"
        sorted_users = sorted(single_factor_users.items(), key=lambda x: -x[1])
        user_list = "; ".join(f"{upn} ({cnt} sign-ins)" for upn, cnt in sorted_users)
        findings.append(Finding(16, sev,
                                f"{single_factor_logins} out of {total} successful sign-ins ({pct:.0f}%) were single-factor (password only, no MFA challenge). "
                                f"This means these sign-ins completed without any second factor being presented.",
                                target=user_list,
                                evidence=f"Single-factor sign-ins: {single_factor_logins} of {total} ({pct:.1f}%). "
                                         f"{len(single_factor_users)} unique account(s) affected. "
                                         f"Detection breakdown: {source_str}.",
                                rec="Investigate why MFA is not being triggered for these accounts. "
                                    "Check Conditional Access policy coverage, exclusions, and trusted locations that may allow MFA bypass. "
                                    "Portal: search 'Conditional Access' in the Entra admin center, review each MFA policy's target "
                                    "users and exclusions. Also search 'Named locations' to review trusted network ranges. "
                                    "To check a specific user's sign-in history: search 'Sign-in logs' in the admin center "
                                    "and filter by the user's UPN to see which CA policies were applied and whether MFA was required. "
                                    "CLI: az rest --method GET --url "
                                    "'https://graph.microsoft.com/beta/auditLogs/signIns?$filter=userPrincipalName eq ''{upn}''&$top=10'"))
    if mfa_logins > 0:
        sorted_mfa = sorted(mfa_users.items(), key=lambda x: -x[1])
        mfa_list = "; ".join(f"{upn} ({cnt})" for upn, cnt in sorted_mfa)
        findings.append(Finding(16, "INFO",
                                f"{mfa_logins} sign-ins ({(mfa_logins/total)*100:.0f}%) successfully used MFA. Methods observed: {', '.join(methods_used.keys()) if methods_used else 'details not recorded'}.",
                                target=mfa_list,
                                evidence=f"MFA confirmed for {mfa_logins} sign-ins from {len(mfa_users)} account(s). Detection breakdown: {source_str}."))
    if legacy_logins > 0:
        legacy_list = "; ".join(sorted(legacy_users))
        findings.append(Finding(16, "HIGH",
                                f"{legacy_logins} sign-in(s) used legacy protocols (POP, IMAP, SMTP, etc.) which cannot perform MFA.",
                                target=legacy_list,
                                evidence=f"clientAppUsed matched a legacy protocol for {legacy_logins} sign-ins from {len(legacy_users)} account(s).",
                                rec="Block legacy authentication protocols via Conditional Access. "
                                    "Portal: search 'Conditional Access' in the Entra admin center, then Policies > New Policy. "
                                    "Under Conditions > Client apps, check Exchange ActiveSync clients and Other clients. "
                                    "Set Grant to Block access and Enable policy to On."))
    return findings

# ───────────────────────────────────────────────────────────────
# Cross-section conclusion compiler
# ───────────────────────────────────────────────────────────────
def compile_conclusions(all_findings, d):
    conclusions = []

    # Helpers to pull real evidence from underlying findings
    def _evidence_for(sec, sev_list=None):
        parts = []
        for f in all_findings:
            if f.sec == sec and (sev_list is None or f.sev in sev_list):
                chunk = f.finding
                if f.target:
                    chunk += f" Affected: {f.target}"
                if f.evidence:
                    chunk += f" ({f.evidence})"
                parts.append(chunk)
        return " | ".join(parts) if parts else ""

    def _targets_for(sec, sev_list=None):
        targets = []
        for f in all_findings:
            if f.sec == sec and (sev_list is None or f.sev in sev_list) and f.target:
                targets.append(f.target)
        return "; ".join(targets) if targets else ""

    sd_on = False
    sd = d.get("sec_defaults")
    if sd and sd.get("isEnabled"):
        sd_on = True

    # 1. No MFA registration + No CA enforcement
    has_no_reg = any(f.sec == 2 and f.sev in ("CRITICAL","HIGH") for f in all_findings)
    has_no_ca = any(f.sec == 6 and f.sev == "CRITICAL" and "No enabled" in f.finding for f in all_findings)
    if has_no_reg and has_no_ca and not sd_on:
        ev = (f"User registration audit found: {_evidence_for(2, ('CRITICAL','HIGH'))}. "
              f"Conditional Access policy audit found: {_evidence_for(6, ('CRITICAL',))}. "
              f"Security Defaults: isEnabled = false.")
        conclusions.append(Finding(0, "CRITICAL",
            "COMBINED: Users with no MFA registered AND no Conditional Access policy enforcing MFA AND Security Defaults OFF. "
            "These accounts are completely unprotected. An attacker with a stolen password gets full access with no second factor.",
            target=_targets_for(2, ("CRITICAL","HIGH")),
            evidence=ev,
            rec="This is the highest priority fix. Enable Security Defaults or create Conditional Access policies and enforce MFA registration. "
                "Portal: search 'Conditional Access' in the Entra admin center to create MFA policies, "
                "or search 'Properties' and enable Security Defaults. "
                "Direct unregistered users to https://aka.ms/mfasetup to enroll."))

    # 2. Admin accounts with weak/no MFA + legacy auth open
    # Only chain if Section 9 has CONFIRMED weak/missing MFA, not just API failures
    has_confirmed_weak_admin = any(f.sec == 9 and f.sev in ("CRITICAL","HIGH") and "could not read" not in f.finding.lower() and "cannot be assessed" not in f.finding.lower() for f in all_findings)
    has_unverified_admin = any(f.sec == 9 and f.sev == "HIGH" and ("could not read" in f.finding.lower() or "cannot be assessed" in f.finding.lower()) for f in all_findings)
    has_legacy_open = any(f.sec == 8 and f.sev == "HIGH" for f in all_findings)

    if has_confirmed_weak_admin and has_legacy_open:
        ev = (f"Admin MFA enrollment audit found: {_evidence_for(9, ('CRITICAL','HIGH'))}. "
              f"Legacy protocol blocking audit found: {_evidence_for(8, ('HIGH',))}")
        conclusions.append(Finding(0, "CRITICAL",
            "COMBINED: Admin accounts with weak or no MFA AND legacy protocols not blocked. "
            "An attacker can use a stolen admin password via IMAP or POP3, completely bypassing MFA because those protocols do not support it.",
            target=_targets_for(9, ("CRITICAL","HIGH")),
            evidence=ev,
            rec="Block legacy authentication immediately and upgrade admin MFA methods to FIDO2 or Authenticator. "
                "Portal: search 'Conditional Access' in the Entra admin center to create a legacy auth block policy "
                "(Conditions > Client apps > Exchange ActiveSync and Other clients, Grant > Block). "
                "Then search 'Users', open each admin account, go to Authentication methods, "
                "and register a FIDO2 key or Windows Hello."))
    elif has_unverified_admin and has_legacy_open:
        ev = (f"Admin MFA enrollment audit: Could not be verified via the API (AccessDenied on /users/{{id}}/authentication/methods). "
              f"Legacy protocol blocking audit found: {_evidence_for(8, ('HIGH',))}")
        conclusions.append(Finding(0, "HIGH",
            "COMBINED: Admin account MFA enrollment could not be verified programmatically AND legacy protocols are not blocked. "
            "If any admin account lacks strong MFA, legacy protocols like IMAP and POP3 would allow password-only access. "
            "Manual verification of admin MFA methods in the Entra admin center is required to confirm or rule out this risk.",
            target=_targets_for(9, ("HIGH",)),
            evidence=ev,
            rec="Verify admin MFA enrollment manually in the Entra admin center, block legacy authentication protocols, "
                "and upgrade admin MFA to FIDO2 or Authenticator. "
                "Portal: search 'Users' in the Entra admin center, open each admin account, "
                "and check Authentication methods for FIDO2, Authenticator, or Windows Hello. "
                "Then search 'Conditional Access' and create a legacy auth block policy "
                "(Conditions > Client apps > Exchange ActiveSync and Other clients, Grant > Block)."))

    # 3. No risk-based CA + no sign-in frequency
    has_no_risk = any(f.sec == 10 and f.sev == "MEDIUM" and "sign-in risk" in f.finding for f in all_findings)
    has_no_freq = any(f.sec == 11 and f.sev == "LOW" for f in all_findings)
    if has_no_risk and has_no_freq:
        ev = (f"Risk-based policy audit found: {_evidence_for(10, ('MEDIUM',))}. "
              f"Session controls audit found: {_evidence_for(11, ('LOW',))}")
        conclusions.append(Finding(0, "MEDIUM",
            "COMBINED: No risk-based Conditional Access triggers AND no session timeout enforcement. "
            "Stolen sessions remain valid indefinitely and suspicious logins do not trigger additional verification.",
            evidence=ev,
            rec="Implement risk-based Conditional Access policies (requires Entra ID P2 license) and add sign-in frequency controls. "
                "Portal: search 'Conditional Access' in the Entra admin center, then create a new policy. "
                "Under Conditions > Sign-in risk, check High and Medium. Under Grant, select Require multifactor authentication. "
                "For session controls: in a separate CA policy targeting admin roles, go to Session > Sign-in frequency "
                "and set it to a short interval such as 4 hours. "
                "CLI to verify existing risk policies: az rest --method GET --url "
                "'https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies'"))

    # 4. Guest MFA trust + no legacy block
    has_guest_trust = any(f.sec == 12 and f.sev == "MEDIUM" for f in all_findings)
    if has_guest_trust and has_legacy_open:
        ev = (f"Cross-tenant MFA trust audit found: {_evidence_for(12, ('MEDIUM',))}. "
              f"Legacy protocol blocking audit found: {_evidence_for(8, ('HIGH',))}")
        conclusions.append(Finding(0, "HIGH",
            "COMBINED: Tenant trusts external MFA claims for guests AND legacy auth not blocked. "
            "A guest whose home tenant has weak MFA can access resources, and legacy protocols bypass even that.",
            evidence=ev,
            rec="Review cross-tenant trust settings and block legacy authentication. "
                "Portal: search 'Cross-tenant access settings' in the Entra admin center, then open Default settings > "
                "Inbound access > Trust settings. Consider unchecking 'Trust multifactor authentication from Microsoft Entra tenants'. "
                "Then search 'Conditional Access' and create a legacy auth block policy "
                "(Conditions > Client apps > Exchange ActiveSync and Other clients, Grant > Block). "
                "CLI to check current trust: az rest --method GET --url "
                "'https://graph.microsoft.com/v1.0/policies/crossTenantAccessPolicy/default'"))

    # 5. Password-only sign-ins observed in logs
    has_password_only = any(f.sec == 16 and f.sev in ("CRITICAL","HIGH","MEDIUM") and "password only" in f.finding.lower() for f in all_findings)
    if has_password_only and has_no_ca:
        ev = (f"Sign-in log analysis found: {_evidence_for(16, ('CRITICAL','HIGH','MEDIUM'))}. "
              f"Conditional Access policy audit found: {_evidence_for(6, ('CRITICAL',))}")
        conclusions.append(Finding(0, "CRITICAL",
            "COMBINED: Sign-in logs confirm users are authenticating with password only AND no CA policies enforce MFA. "
            "This is not theoretical. The logs prove MFA is not being used in practice.",
            target=_targets_for(16, ("CRITICAL","HIGH","MEDIUM")),
            evidence=ev,
            rec="Immediate action required: enforce MFA through Conditional Access policies or Security Defaults. "
                "Portal: search 'Conditional Access' in the Entra admin center and create a policy targeting All Users "
                "with Grant > Require multifactor authentication, set to On. "
                "Alternatively, search 'Properties' and enable Security Defaults for baseline MFA protection. "
                "Direct all users to https://aka.ms/mfasetup to register MFA methods immediately."))

    return conclusions

# ───────────────────────────────────────────────────────────────
# Output: CSV
# ───────────────────────────────────────────────────────────────
def write_csv(all_findings, conclusions, outdir):
    path = os.path.join(outdir, "mfa_audit_results.csv")
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["Section", "What This Checks", "Severity", "Finding", "Account or Policy", "Evidence", "Recommendation"])
        for finding in all_findings:
            sec_info = SECTIONS.get(finding.sec, ("","",""))
            sec_label = f"{finding.sec}. {sec_info[0]}" if finding.sec > 0 else "CROSS-SECTION CONCLUSION"
            what = sec_info[1] if finding.sec > 0 else "Combined analysis across multiple sections"
            w.writerow([sec_label, what, finding.sev, finding.finding, finding.target, finding.evidence, finding.rec])
        for c in conclusions:
            w.writerow(["CROSS-SECTION CONCLUSION", "Combined analysis across multiple sections",
                         c.sev, c.finding, c.target, c.evidence, c.rec])
    return path

# ───────────────────────────────────────────────────────────────
# Output: TXT report
# ───────────────────────────────────────────────────────────────
def write_txt(all_findings, conclusions, outdir):
    path = os.path.join(outdir, "mfa_audit_report.txt")
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = []
    lines.append("=" * 80)
    lines.append("ENTRA ID MFA CONFIGURATION AUDIT REPORT")
    lines.append(f"Generated: {now}")
    lines.append("=" * 80)
    lines.append("")
    lines.append("AUTHORIZATION NOTICE: This audit was performed as part of an authorized")
    lines.append("penetration test engagement. All queries were read-only Graph API calls.")
    lines.append("No configuration changes were made to the tenant.")
    lines.append("")
    lines.append("-" * 80)

    # Group findings by section
    by_sec = defaultdict(list)
    for f in all_findings:
        by_sec[f.sec].append(f)

    for sec_num in sorted(SECTIONS.keys()):
        title, description, api = SECTIONS[sec_num]
        lines.append("")
        lines.append(f"SECTION {sec_num}: {title}")
        lines.append(f"What this checks: {description}")
        lines.append(f"API queried: {api}")
        lines.append("-" * 40)
        section_findings = by_sec.get(sec_num, [])
        if not section_findings:
            lines.append("  No findings for this section.")
        for f in section_findings:
            lines.append(f"  [{f.sev}] {f.finding}")
            if f.target:
                lines.append(f"    Affected: {f.target}")
            if f.evidence:
                lines.append(f"    Evidence: {f.evidence}")
            if f.rec:
                lines.append(f"    Recommendation: {f.rec}")
            lines.append("")
        lines.append("-" * 80)

    # Conclusions
    if conclusions:
        lines.append("")
        lines.append("=" * 80)
        lines.append("OVERALL ASSESSMENT: CROSS-SECTION CONCLUSIONS")
        lines.append("The findings below combine evidence from multiple sections above to show")
        lines.append("how individual weaknesses chain together into larger risks.")
        lines.append("=" * 80)
        for c in conclusions:
            lines.append("")
            lines.append(f"  [{c.sev}] {c.finding}")
            if c.evidence:
                lines.append(f"    Evidence: {c.evidence}")
            if c.rec:
                lines.append(f"    Recommendation: {c.rec}")
        lines.append("")
        lines.append("=" * 80)

    # Severity summary
    sev_counts = defaultdict(int)
    for f in all_findings + conclusions:
        if f.sev != "INFO":
            sev_counts[f.sev] += 1
    lines.append("")
    lines.append("FINDING SEVERITY SUMMARY")
    lines.append("-" * 40)
    for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        if sev_counts.get(s, 0) > 0:
            lines.append(f"  {s}: {sev_counts[s]}")
    info_count = sum(1 for f in all_findings + conclusions if f.sev == "INFO")
    lines.append(f"  INFO: {info_count}")
    lines.append("")
    lines.append("END OF REPORT")
    lines.append("=" * 80)

    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    return path

# ───────────────────────────────────────────────────────────────
# Output: Pentest findings report (copy-paste ready)
# ───────────────────────────────────────────────────────────────
def _finding_title(f):
    """Generate a short professional finding name from a Finding object."""
    sec = f.sec
    text = f.finding.lower()
    if sec == 0:
        if "no mfa registered" in text and "no conditional access" in text:
            return "Users Completely Unprotected by MFA"
        if "weak or no mfa" in text and "legacy" in text:
            return "Admin Accounts Exploitable via Legacy Protocols"
        if "no risk-based" in text and "no session" in text:
            return "No Automated Response to Suspicious Sign-Ins"
        if "guest" in text and "legacy" in text:
            return "External Guest Access Weakened by Legacy Protocol Support"
        if "password only" in text and "logs confirm" in text:
            return "Sign-In Logs Confirm MFA Not Enforced"
        return "Combined Cross-Section Finding"
    titles = {
        1: {
            "MEDIUM": "Security Defaults Disabled",
        },
        2: {
            "CRITICAL": "Users With No MFA Methods Registered",
            "HIGH": "Users With No MFA Methods Registered",
        },
        3: {
            "HIGH": "Admin Accounts With Per-User MFA Disabled",
            "MEDIUM": "Admin Accounts With Per-User MFA Disabled",
        },
        4: {
            "MEDIUM": "Weak Authentication Methods Enabled Tenant-Wide",
        },
        5: {
            "HIGH": "Authenticator Push Notifications Lack Number Matching",
        },
        6: {
            "CRITICAL": "No Conditional Access Policies Enforce MFA",
            "HIGH": "MFA Policy Exclusions Leave Accounts Unprotected",
            "MEDIUM": "Conditional Access Policies in Report-Only Mode",
        },
        7: {
            "MEDIUM": "Trusted Network Locations May Bypass MFA",
        },
        8: {
            "HIGH": "Legacy Authentication Protocols Not Blocked",
        },
        9: {
            "CRITICAL": "Admin Accounts Have No MFA Methods Registered",
            "HIGH": "Admin Account MFA Methods Could Not Be Verified" if "could not read" in text else "Admin Accounts Using Weak MFA Methods Only",
        },
        10: {
            "MEDIUM": "No Risk-Based Conditional Access Triggers Configured",
        },
        11: {
            "MEDIUM": "Persistent Browser Sessions Never Expire",
            "LOW": "No Sign-In Frequency Policy Configured",
        },
        12: {
            "MEDIUM": "Tenant Trusts External MFA Claims for Guest Users",
        },
        13: {
            "HIGH": "Accounts Excluded From All MFA Policies",
        },
        14: {
            "MEDIUM": "Temporary Access Pass Policy Weakness",
        },
        15: {
            "MEDIUM": "Weak Methods Allowed for Self-Service Password Reset",
        },
        16: {
            "CRITICAL": "Majority of Sign-Ins Use Password Only",
            "HIGH": "Single-Factor Sign-Ins Detected in Logs" if "single-factor" in text or "password only" in text
                    else ("Legacy Protocol Sign-Ins Detected" if "legacy" in text
                    else "Sign-In Log MFA Fields Not Readable"),
            "MEDIUM": "Single-Factor Sign-Ins Detected in Logs",
        },
    }
    sec_titles = titles.get(sec, {})
    return sec_titles.get(f.sev, f"Section {sec} Finding")


def write_findings_report(all_findings, conclusions, outdir):
    path = os.path.join(outdir, "mfa_findings.txt")
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = []
    lines.append("=" * 80)
    lines.append("ENTRA ID MFA AUDIT — PENETRATION TEST FINDINGS")
    lines.append(f"Generated: {now}")
    lines.append(f"Tool version: {VERSION}")
    lines.append("=" * 80)
    lines.append("")
    lines.append("This file contains report-ready findings from the Entra ID MFA")
    lines.append("Configuration Audit. Each finding below can be copied directly into")
    lines.append("a penetration test report. CRITICAL, HIGH, MEDIUM, and LOW severity")
    lines.append("findings are included. Informational items are omitted.")
    lines.append("See mfa_audit_report.txt for the full audit output.")
    lines.append("")
    lines.append("All data was collected via read-only Microsoft Graph API queries")
    lines.append("during an authorized penetration test engagement. No configuration")
    lines.append("changes were made to the tenant.")
    lines.append("")
    lines.append("-" * 80)

    # Collect CRITICAL, HIGH, MEDIUM, LOW findings (skip INFO)
    reportable = [f for f in all_findings if f.sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW")]
    reportable_conclusions = [c for c in conclusions if c.sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW")]

    finding_num = 0

    # Individual section findings first
    for f in reportable:
        finding_num += 1
        sec_info = SECTIONS.get(f.sec, ("", "", ""))
        title = _finding_title(f)
        api_line = sec_info[2] if f.sec > 0 else "Cross-referenced from multiple audit sections"

        lines.append("")
        lines.append(f"FINDING {finding_num}")
        lines.append("-" * 40)
        lines.append(f"Finding Name:     {title}")
        lines.append(f"Severity:         {f.sev}")
        lines.append(f"Audit Section:    {f.sec}. {sec_info[0]}" if f.sec > 0 else f"Audit Section:    Cross-Section Conclusion")
        lines.append("")
        lines.append(f"Description:")
        # Wrap description nicely
        desc = f.finding
        lines.append(f"  {desc}")
        lines.append("")
        lines.append(f"Evidence:")
        lines.append(f"  Data source: {api_line}")
        if f.evidence:
            lines.append(f"  {f.evidence}")
        lines.append("")
        if f.rec:
            lines.append(f"Remediation:")
            lines.append(f"  {f.rec}")
            lines.append("")
        if f.target:
            lines.append(f"Affected Assets:")
            # Split long target lists into readable lines
            targets = f.target.split("; ")
            for t in targets:
                lines.append(f"  - {t}")
            lines.append("")
        lines.append("-" * 80)

    # Cross-section conclusions
    if reportable_conclusions:
        lines.append("")
        lines.append("=" * 80)
        lines.append("COMBINED FINDINGS (CROSS-SECTION ANALYSIS)")
        lines.append("The findings below combine evidence from multiple sections to show")
        lines.append("how individual weaknesses chain together into larger risks.")
        lines.append("=" * 80)
        for c in reportable_conclusions:
            finding_num += 1
            title = _finding_title(c)
            lines.append("")
            lines.append(f"FINDING {finding_num}")
            lines.append("-" * 40)
            lines.append(f"Finding Name:     {title}")
            lines.append(f"Severity:         {c.sev}")
            lines.append(f"Audit Section:    Cross-Section Conclusion")
            lines.append("")
            lines.append(f"Description:")
            lines.append(f"  {c.finding}")
            lines.append("")
            lines.append(f"Evidence:")
            if c.evidence:
                lines.append(f"  {c.evidence}")
            lines.append("")
            if c.rec:
                lines.append(f"Remediation:")
                lines.append(f"  {c.rec}")
                lines.append("")
            if c.target:
                lines.append(f"Affected Assets:")
                for t in c.target.split("; "):
                    lines.append(f"  - {t}")
                lines.append("")
            lines.append("-" * 80)

    # Summary
    lines.append("")
    lines.append("=" * 80)
    lines.append("FINDINGS SUMMARY")
    lines.append("=" * 80)
    sev_counts = defaultdict(int)
    for f in reportable + reportable_conclusions:
        sev_counts[f.sev] += 1
    lines.append(f"  Total reportable findings: {finding_num}")
    for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        if sev_counts.get(s, 0) > 0:
            lines.append(f"  {s}: {sev_counts[s]}")
    lines.append("")
    lines.append("END OF FINDINGS")
    lines.append("=" * 80)

    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))
    return path
def print_findings(all_findings, conclusions, verbose):
    print(f"\n{C.BLD}{'='*70}{C.RST}")
    print(f"{C.BLD}  ENTRA ID MFA CONFIGURATION AUDIT RESULTS{C.RST}")
    print(f"{C.BLD}{'='*70}{C.RST}\n")

    by_sec = defaultdict(list)
    for f in all_findings:
        by_sec[f.sec].append(f)

    for sec_num in sorted(SECTIONS.keys()):
        title, description, api = SECTIONS[sec_num]
        sec_findings = by_sec.get(sec_num, [])
        non_info = [f for f in sec_findings if f.sev != "INFO"]
        info = [f for f in sec_findings if f.sev == "INFO"]
        print(f"{C.BLD}Section {sec_num}: {title}{C.RST}")
        print(f"  {C.CYN}{description}{C.RST}")
        if verbose:
            print(f"  API: {api}")
        for f in non_info:
            color = sev_color(f.sev)
            print(f"  {color}[{f.sev}]{C.RST} {f.finding}")
            if f.target:
                # Truncate long account lists for console readability
                display_target = f.target
                if len(display_target) > 200:
                    display_target = display_target[:200] + "... (see CSV/TXT for full list)"
                if verbose:
                    print(f"    Affected: {display_target}")
                else:
                    print(f"    Affected: {display_target}")
            if verbose and f.evidence:
                print(f"    Evidence: {f.evidence}")
        # Always show INFO findings so sections never appear blank
        for f in info:
            print(f"  {C.GRN}[INFO]{C.RST} {f.finding}")
            if verbose and f.evidence:
                print(f"    Evidence: {f.evidence}")
        if not sec_findings:
            print(f"  {C.GRN}[INFO]{C.RST} No findings for this section.")
        print()

    if conclusions:
        print(f"{C.BLD}{'='*70}{C.RST}")
        print(f"{C.BLD}  CROSS-SECTION CONCLUSIONS{C.RST}")
        print(f"{C.BLD}{'='*70}{C.RST}\n")
        for c in conclusions:
            color = sev_color(c.sev)
            print(f"  {color}[{c.sev}]{C.RST} {c.finding}")
            if c.rec:
                print(f"    {C.YEL}Recommendation:{C.RST} {c.rec}")
            print()

    # Summary bar
    sev_counts = defaultdict(int)
    for f in all_findings + conclusions:
        if f.sev != "INFO":
            sev_counts[f.sev] += 1
    print(f"{C.BLD}{'='*70}{C.RST}")
    summary_parts = []
    for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        cnt = sev_counts.get(s, 0)
        if cnt > 0:
            color = sev_color(s)
            summary_parts.append(f"{color}{cnt} {s}{C.RST}")
    if summary_parts:
        print(f"  Findings: {' | '.join(summary_parts)}")
    else:
        print(f"  {C.GRN}No actionable findings. MFA configuration looks solid.{C.RST}")
    print(f"{C.BLD}{'='*70}{C.RST}\n")

# ───────────────────────────────────────────────────────────────
# Main
# ───────────────────────────────────────────────────────────────
def main():
    ap = argparse.ArgumentParser(description="Entra ID MFA Configuration Auditor")
    ap.add_argument("-v", "--verbose", action="store_true", help="Show detailed evidence and INFO findings on screen")
    ap.add_argument("-o", "--output-dir", default=".", help="Directory for CSV and TXT output files (default: current directory)")
    ap.add_argument("--skip-signins", action="store_true", help="Skip sign-in log analysis (Section 16) if you lack AuditLog.Read.All")
    ap.add_argument("--no-color", action="store_true", help="Disable colored output")
    args = ap.parse_args()

    if args.no_color:
        C.off()

    os.makedirs(args.output_dir, exist_ok=True)

    print(f"\n{C.BLD}Entra ID MFA Configuration Auditor v{VERSION}{C.RST}")
    print(f"{'='*40}")
    print(f"Running 16 audit checks against Microsoft Graph API.")
    print(f"All queries are read-only. No changes will be made.\n")

    # Phase 1: collect data
    data = fetch_all(args.verbose, args.skip_signins)

    # Phase 2: analyze
    print(f"{C.BLD}[ Phase 2 ] Analyzing collected data ...{C.RST}\n")
    analyzers = [
        a01_security_defaults, a02_user_registration, a03_per_user_mfa,
        a04_auth_methods_policy, a05_authenticator_push, a06_conditional_access,
        a07_named_locations, a08_legacy_auth_blocking, a09_admin_method_strength,
        a10_risk_based_ca, a11_session_controls, a12_cross_tenant,
        a13_break_glass, a14_tap_policy, a15_sspr_methods, a16_signin_ground_truth,
    ]
    all_findings = []
    for fn in analyzers:
        try:
            all_findings.extend(fn(data))
        except Exception as e:
            sec_num = analyzers.index(fn) + 1
            all_findings.append(Finding(sec_num, "INFO", f"Analysis error in this section: {e}",
                                        evidence=str(e)))

    # Cross-section conclusions
    conclusions = compile_conclusions(all_findings, data)

    # Output
    print_findings(all_findings, conclusions, args.verbose)

    csv_path = write_csv(all_findings, conclusions, args.output_dir)
    txt_path = write_txt(all_findings, conclusions, args.output_dir)
    findings_path = write_findings_report(all_findings, conclusions, args.output_dir)

    print(f"  {C.GRN}CSV saved:{C.RST} {csv_path}")
    print(f"  {C.GRN}TXT saved:{C.RST} {txt_path}")
    print(f"  {C.GRN}Findings saved:{C.RST} {findings_path}")
    print()

if __name__ == "__main__":
    main()
