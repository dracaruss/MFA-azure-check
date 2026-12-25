#!/usr/bin/env python3
"""
mfa_audit.py  —  Entra ID MFA Configuration Auditor
Author: Russell (Thrive Offensive Security)

Five read-only Graph API checks in one pass:
  1. User MFA gap analysis (members vs guests vs disabled)
  2. Conditional Access policy review (state, exclusions, auth controls)
  3. Admin MFA method inventory (strong vs weak methods)
  4. Cross-tenant MFA trust (B2B guest MFA acceptance)
  5. Sign-in log ground truth (actual auth methods on recent logins)

Requirements:
  - Azure CLI authenticated: az login
  - Graph permissions: User.Read.All, Policy.Read.All,
    UserAuthenticationMethod.Read.All, AuditLog.Read.All

Usage:
  python3 mfa_audit.py
  python3 mfa_audit.py -v -o ./client_results
  python3 mfa_audit.py --skip-signins --no-color
"""

import argparse
import csv
import json
import os
import subprocess
import sys
from datetime import datetime


# ── Colors ────────────────────────────────────────────────────────────────────

class C:
    R = "\033[91m"; G = "\033[92m"; Y = "\033[93m"; B = "\033[94m"
    M = "\033[95m"; CY = "\033[96m"; BD = "\033[1m"; DM = "\033[2m"
    X = "\033[0m"

    @classmethod
    def off(cls):
        for attr in ("R", "G", "Y", "B", "M", "CY", "BD", "DM", "X"):
            setattr(cls, attr, "")


WEAK_METHODS = {"sms", "email", "mobilePhone", "voiceCall"}
STRONG_METHODS = {
    "fido2SecurityKey", "microsoftAuthenticatorPasswordless",
    "windowsHelloForBusiness", "passKeyDeviceBound",
}


# ── Graph API helper ─────────────────────────────────────────────────────────

def graph_get(uri, paginate=True):
    """Call az rest against Microsoft Graph, following @odata.nextLink when
    paginate is True.  Returns (data_or_list, error_string)."""
    items = []
    cur = uri
    while cur:
        try:
            proc = subprocess.run(
                ["az", "rest", "--method", "GET", "--uri", cur, "--output", "json"],
                capture_output=True, text=True, timeout=120,
            )
        except FileNotFoundError:
            return None, "az CLI not found — install it and run 'az login'"
        except subprocess.TimeoutExpired:
            return None, "request timed out (120 s)"

        if proc.returncode != 0:
            msg = proc.stderr.strip().splitlines()
            for ln in msg:
                if any(k in ln for k in ("403", "Forbidden", "Authorization_RequestDenied")):
                    return None, "permission denied — check Graph API permissions"
                if any(k in ln for k in ("401", "Unauthorized")):
                    return None, "not authenticated — run 'az login'"
            return None, (msg[0] if msg else "unknown az rest error")[:300]

        try:
            body = json.loads(proc.stdout)
        except json.JSONDecodeError:
            return None, "invalid JSON in response"

        if "error" in body:
            return None, body["error"].get("message", "Graph API error")

        if "value" in body:
            items.extend(body["value"])
            cur = body.get("@odata.nextLink") if paginate else None
        else:
            return body, None          # single-object endpoint

    return items, None


# ── Tenant banner ─────────────────────────────────────────────────────────────

def tenant_banner():
    """Print and return tenant context from the current az session."""
    try:
        proc = subprocess.run(
            ["az", "account", "show", "--output", "json"],
            capture_output=True, text=True, timeout=15,
        )
        if proc.returncode == 0:
            acct = json.loads(proc.stdout)
            tid = acct.get("tenantId", "?")
            name = acct.get("name", "?")
            user = acct.get("user", {}).get("name", "?")
            print(f"  {C.DM}Tenant:  {tid}{C.X}")
            print(f"  {C.DM}Account: {name}  ({user}){C.X}")
            return tid, name
    except Exception:
        pass
    return "unknown", "unknown"


# ── 0  Security Defaults ─────────────────────────────────────────────────────

def check_security_defaults():
    data, err = graph_get(
        "https://graph.microsoft.com/v1.0/policies/"
        "identitySecurityDefaultsEnforcementPolicy",
        paginate=False,
    )
    if err:
        return None
    return data.get("isEnabled", False)


# ── 1  User MFA gaps ─────────────────────────────────────────────────────────

def audit_users(verbose):
    print(f"\n{C.BD}{C.CY}[1/5] User MFA Gap Analysis{C.X}")

    users_raw, err = graph_get(
        "https://graph.microsoft.com/v1.0/users"
        "?$select=id,userPrincipalName,displayName,userType,accountEnabled"
        "&$top=999"
    )
    if err:
        print(f"  {C.R}FAIL{C.X}  Users: {err}")
        return None, {}

    mfa_raw, err2 = graph_get(
        "https://graph.microsoft.com/v1.0/reports/authenticationMethods/"
        "userRegistrationDetails?$top=999"
    )
    if err2:
        print(f"  {C.R}FAIL{C.X}  MFA registration: {err2}")
        return None, {}

    users = {u["id"]: u for u in users_raw}
    mfa_map = {m["id"]: m for m in mfa_raw}

    gaps = []
    guests = []
    disabled_n = 0
    with_mfa = 0
    total_members = 0

    for uid, u in users.items():
        upn = u.get("userPrincipalName", "")
        guest = u.get("userType") == "Guest" or "#EXT#" in upn
        enabled = u.get("accountEnabled", False)

        if guest:
            mi = mfa_map.get(uid, {})
            guests.append(dict(
                upn=upn, enabled=enabled,
                display_name=u.get("displayName", ""),
                mfa_capable=mi.get("isMfaCapable", "N/A"),
            ))
            continue

        if not enabled:
            disabled_n += 1
            continue

        total_members += 1
        mi = mfa_map.get(uid, {})

        if not mi.get("isMfaCapable", False):
            gaps.append(dict(
                upn=upn, is_admin=mi.get("isAdmin", False),
                display_name=u.get("displayName", ""),
                methods=mi.get("methodsRegistered", []),
            ))
        else:
            with_mfa += 1

    gaps.sort(key=lambda x: (not x["is_admin"], x["upn"]))
    admin_gaps = sum(1 for g in gaps if g["is_admin"])

    if not gaps:
        print(f"  {C.G}PASS{C.X}  All {total_members} enabled members have MFA")
    else:
        sev = f"{C.R}CRITICAL{C.X}" if admin_gaps else f"{C.Y}HIGH{C.X}"
        print(f"  {sev}  {len(gaps)}/{total_members} enabled members lack MFA")
        if admin_gaps:
            print(f"         {C.R}{admin_gaps} are admin accounts{C.X}")

    print(f"  {C.DM}Guests: {len(guests)}  |  Disabled: {disabled_n}{C.X}")

    if verbose and gaps:
        print(f"\n  {C.BD}Members without MFA:{C.X}")
        for g in gaps:
            flag = f" {C.R}[ADMIN]{C.X}" if g["is_admin"] else ""
            print(f"    {g['upn']}{flag}")

    if verbose and guests:
        show = guests[:25]
        print(f"\n  {C.BD}Guest accounts (first {len(show)}):{C.X}")
        for g in show:
            st = f"{C.G}Enabled{C.X}" if g["enabled"] else f"{C.DM}Disabled{C.X}"
            print(f"    {g['upn']}  [{st}]")
        if len(guests) > 25:
            print(f"    {C.DM}...and {len(guests) - 25} more{C.X}")

    return dict(
        gaps=gaps, guests=guests, disabled=disabled_n,
        total_members=total_members, with_mfa=with_mfa,
    ), users


# ── 2  Conditional Access policies ───────────────────────────────────────────

def audit_ca(verbose, users_by_id):
    print(f"\n{C.BD}{C.CY}[2/5] Conditional Access Policy Review{C.X}")

    policies, err = graph_get(
        "https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies"
    )
    if err:
        print(f"  {C.R}FAIL{C.X}  {err}")
        return None

    rows = []
    report_only = 0
    mfa_n = 0
    excl_n = 0

    for p in policies:
        state = p.get("state", "unknown")
        name = p.get("displayName", "Unnamed")
        uc = p.get("conditions", {}).get("users", {})
        gc = p.get("grantControls") or {}

        built = gc.get("builtInControls", [])
        strength = (gc.get("authenticationStrength") or {}).get("displayName", "")
        has_mfa = "mfa" in built or bool(strength)

        exc_uids = uc.get("excludeUsers", [])
        exc_gids = uc.get("excludeGroups", [])
        has_exc = bool(exc_uids) or bool(exc_gids)

        # resolve excluded user GUIDs to UPNs where possible
        exc_upns = []
        for uid in exc_uids:
            u = users_by_id.get(uid)
            exc_upns.append(u["userPrincipalName"] if u else uid)

        if state == "enabledForReportingButNotEnforced":
            report_only += 1
        if has_mfa:
            mfa_n += 1
        if has_exc and has_mfa:
            excl_n += 1

        rows.append(dict(
            name=name, state=state, has_mfa=has_mfa,
            strength=strength,
            built_in=", ".join(built) or "none",
            inc_users=", ".join(uc.get("includeUsers", [])) or "none",
            inc_roles=", ".join(uc.get("includeRoles", [])) or "none",
            exc_users_resolved=exc_upns,
            exc_groups=exc_gids,
            exc_users_count=len(exc_uids),
            exc_groups_count=len(exc_gids),
        ))

    total = len(policies)
    print(f"  {C.B}INFO{C.X}  {total} policies found, {mfa_n} enforce MFA")
    if report_only:
        print(f"  {C.Y}WARN{C.X}  {report_only} MFA policies in report-only (not enforcing)")
    if excl_n:
        print(f"  {C.Y}WARN{C.X}  {excl_n} MFA policies have user/group exclusions")

    if verbose:
        print()
        for r in rows:
            sc = {
                "enabled": C.G,
                "enabledForReportingButNotEnforced": C.Y,
            }.get(r["state"], C.DM)
            mfa_tag = f" {C.G}[MFA]{C.X}" if r["has_mfa"] else ""
            st = f" (strength: {r['strength']})" if r["strength"] else ""
            print(f"  {sc}[{r['state']}]{C.X} {r['name']}{mfa_tag}{st}")
            if r["exc_users_resolved"]:
                print(f"    {C.Y}Excluded users: {', '.join(r['exc_users_resolved'])}{C.X}")
            if r["exc_groups"]:
                print(f"    {C.Y}Excluded groups: {len(r['exc_groups'])} group(s){C.X}")

    return dict(
        policies=rows, total=total, mfa_enforcing=mfa_n,
        report_only=report_only, with_exclusions=excl_n,
    )


# ── 3  Admin MFA methods ─────────────────────────────────────────────────────

def audit_admin_methods(verbose):
    print(f"\n{C.BD}{C.CY}[3/5] Admin MFA Method Inventory{C.X}")

    details, err = graph_get(
        "https://graph.microsoft.com/v1.0/reports/authenticationMethods/"
        "userRegistrationDetails?$top=999"
    )
    if err:
        print(f"  {C.R}FAIL{C.X}  {err}")
        return None

    admins = []
    for d in details:
        if not d.get("isAdmin"):
            continue
        methods = d.get("methodsRegistered", [])
        weak = [m for m in methods if m in WEAK_METHODS]
        strong = [m for m in methods if m in STRONG_METHODS]
        cap = d.get("isMfaCapable", False)
        pwl = d.get("isPasswordlessCapable", False)
        admins.append(dict(
            upn=d.get("userPrincipalName", ""),
            mfa=cap, passwordless=pwl,
            methods=methods, weak=weak, strong=strong,
            only_weak=bool(weak) and not bool(strong) and not pwl,
        ))

    no_mfa = [a for a in admins if not a["mfa"]]
    only_weak = [a for a in admins if a["only_weak"]]
    has_weak = [a for a in admins if a["weak"]]

    print(f"  {C.B}INFO{C.X}  {len(admins)} admin accounts")
    if no_mfa:
        print(f"  {C.R}CRITICAL{C.X}  {len(no_mfa)} admins have NO MFA registered")
    if only_weak:
        print(f"  {C.Y}HIGH{C.X}  {len(only_weak)} admins rely solely on weak MFA (SMS/email/voice)")
    elif has_weak:
        print(f"  {C.Y}MEDIUM{C.X}  {len(has_weak)} admins have weak fallbacks alongside strong methods")
    if not no_mfa and not has_weak:
        print(f"  {C.G}PASS{C.X}  All admins use strong MFA")

    if verbose and admins:
        print()
        for a in admins:
            mt = f"{C.G}MFA{C.X}" if a["mfa"] else f"{C.R}NO MFA{C.X}"
            pl = f" {C.G}Passwordless{C.X}" if a["passwordless"] else ""
            ms = ", ".join(a["methods"]) or "none"
            wk = f" {C.Y}[weak: {', '.join(a['weak'])}]{C.X}" if a["weak"] else ""
            print(f"  {a['upn']}  [{mt}]{pl}")
            print(f"    Methods: {ms}{wk}")

    return dict(
        admins=admins, total=len(admins),
        no_mfa=len(no_mfa), only_weak=len(only_weak),
        has_weak=len(has_weak),
    )


# ── 4  Cross-tenant trust ────────────────────────────────────────────────────

def audit_cross_tenant(verbose):
    print(f"\n{C.BD}{C.CY}[4/5] Cross-Tenant MFA Trust (B2B Guests){C.X}")

    data, err = graph_get(
        "https://graph.microsoft.com/v1.0/policies/"
        "crossTenantAccessPolicy/default",
        paginate=False,
    )
    if err:
        print(f"  {C.R}FAIL{C.X}  {err}")
        return None

    ib = data.get("inboundTrust") or {}
    mfa_ok = ib.get("isMfaAccepted", False)
    comp = ib.get("isCompliantDeviceAccepted", False)
    hybrid = ib.get("isHybridAzureADJoinedDeviceAccepted", False)

    if mfa_ok:
        print(f"  {C.G}INFO{C.X}  Guest MFA from home tenants is TRUSTED")
    else:
        print(f"  {C.Y}WARN{C.X}  Guest MFA from home tenants is NOT trusted")

    if verbose:
        print(f"    Compliant device trusted:  {comp}")
        print(f"    Hybrid AADJ trusted:       {hybrid}")

    return dict(mfa_trusted=mfa_ok, compliant=comp, hybrid=hybrid)


# ── 5  Sign-in logs ──────────────────────────────────────────────────────────

def audit_signins(verbose):
    print(f"\n{C.BD}{C.CY}[5/5] Sign-in Log Ground Truth{C.X}")

    raw, err = graph_get(
        "https://graph.microsoft.com/v1.0/auditLogs/signIns"
        "?$filter=status/errorCode eq 0&$top=50",
        paginate=False,
    )
    if err:
        print(f"  {C.R}FAIL{C.X}  {err}")
        return None

    if isinstance(raw, dict):
        raw = raw.get("value", [])

    rows = []
    single = 0
    for s in raw:
        req = s.get("authenticationRequirement", "")
        dets = s.get("authenticationDetails", [])
        meths = [d.get("authenticationMethod", "") for d in dets
                 if d.get("authenticationMethod")]
        if req == "singleFactorAuthentication":
            single += 1
        rows.append(dict(
            upn=s.get("userPrincipalName", ""),
            app=s.get("appDisplayName", ""),
            requirement=req, methods=meths,
            ts=s.get("createdDateTime", ""),
        ))

    if single == 0:
        print(f"  {C.G}PASS{C.X}  All {len(rows)} sampled sign-ins used MFA")
    else:
        print(f"  {C.Y}WARN{C.X}  {single}/{len(rows)} sign-ins were single-factor")

    if verbose:
        print()
        for r in rows[:25]:
            tag = (f"{C.R}SingleFactor{C.X}"
                   if r["requirement"] == "singleFactorAuthentication"
                   else f"{C.G}MFA{C.X}")
            ms = ", ".join(r["methods"]) or "N/A"
            print(f"  {r['upn']} -> {r['app']}  [{tag}]  methods: {ms}")
        if len(rows) > 25:
            print(f"  {C.DM}...{len(rows) - 25} more in CSV{C.X}")

    return dict(signins=rows, total=len(rows), single_factor=single)


# ── CSV / TXT output ─────────────────────────────────────────────────────────

def _csv(path, headers, dicts):
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=headers, extrasaction="ignore")
        w.writeheader()
        w.writerows(dicts)


def save(outdir, ud, ca, ad, ct, si, tenant_name):
    os.makedirs(outdir, exist_ok=True)
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    written = []

    # CSV: enabled members without MFA
    if ud and ud["gaps"]:
        p = os.path.join(outdir, "mfa_gaps_members.csv")
        _csv(p, ["upn", "display_name", "is_admin", "methods_registered"],
             [dict(upn=g["upn"], display_name=g["display_name"],
                   is_admin=g["is_admin"],
                   methods_registered="; ".join(g["methods"]) or "none")
              for g in ud["gaps"]])
        written.append(p)

    # CSV: guest accounts
    if ud and ud["guests"]:
        p = os.path.join(outdir, "guest_accounts.csv")
        _csv(p, ["upn", "display_name", "enabled", "mfa_capable"],
             [dict(upn=g["upn"], display_name=g["display_name"],
                   enabled=g["enabled"], mfa_capable=g["mfa_capable"])
              for g in ud["guests"]])
        written.append(p)

    # CSV: CA policies
    if ca and ca["policies"]:
        p = os.path.join(outdir, "ca_policies.csv")
        _csv(p, ["name", "state", "enforces_mfa", "auth_strength",
                 "built_in_controls", "include_users", "include_roles",
                 "excluded_users", "excluded_groups_count"],
             [dict(name=r["name"], state=r["state"], enforces_mfa=r["has_mfa"],
                   auth_strength=r["strength"],
                   built_in_controls=r["built_in"],
                   include_users=r["inc_users"], include_roles=r["inc_roles"],
                   excluded_users="; ".join(r["exc_users_resolved"]) or "none",
                   excluded_groups_count=r["exc_groups_count"])
              for r in ca["policies"]])
        written.append(p)

    # CSV: admin MFA methods
    if ad and ad["admins"]:
        p = os.path.join(outdir, "admin_mfa_methods.csv")
        _csv(p, ["upn", "mfa_capable", "passwordless", "methods",
                 "weak_methods", "only_weak_mfa"],
             [dict(upn=a["upn"], mfa_capable=a["mfa"],
                   passwordless=a["passwordless"],
                   methods="; ".join(a["methods"]) or "none",
                   weak_methods="; ".join(a["weak"]) or "none",
                   only_weak_mfa=a["only_weak"])
              for a in ad["admins"]])
        written.append(p)

    # CSV: sign-in log sample
    if si and si["signins"]:
        p = os.path.join(outdir, "signin_auth_methods.csv")
        _csv(p, ["upn", "app", "auth_requirement", "methods_used", "timestamp"],
             [dict(upn=s["upn"], app=s["app"],
                   auth_requirement=s["requirement"],
                   methods_used="; ".join(s["methods"]) or "N/A",
                   timestamp=s["ts"])
              for s in si["signins"]])
        written.append(p)

    # TXT summary report
    p = os.path.join(outdir, "mfa_audit_summary.txt")
    with open(p, "w") as f:
        f.write(f"MFA AUDIT SUMMARY\n")
        f.write(f"Tenant: {tenant_name}\n")
        f.write(f"Generated: {ts}\n")
        f.write(f"{'=' * 60}\n\n")

        if ud:
            ag = sum(1 for g in ud["gaps"] if g["is_admin"])
            f.write("USER MFA GAPS\n")
            f.write(f"  Enabled members:         {ud['total_members']}\n")
            f.write(f"  With MFA:                {ud['with_mfa']}\n")
            f.write(f"  WITHOUT MFA:             {len(ud['gaps'])}\n")
            f.write(f"  Admin gaps:              {ag}\n")
            f.write(f"  Guests:                  {len(ud['guests'])}\n")
            f.write(f"  Disabled:                {ud['disabled']}\n\n")
            if ud["gaps"]:
                f.write("  ACCOUNTS WITHOUT MFA:\n")
                for g in ud["gaps"]:
                    fl = " [ADMIN]" if g["is_admin"] else ""
                    f.write(f"    {g['upn']}{fl}\n")
                f.write("\n")

        if ca:
            f.write("CONDITIONAL ACCESS POLICIES\n")
            f.write(f"  Total:                   {ca['total']}\n")
            f.write(f"  Enforcing MFA:           {ca['mfa_enforcing']}\n")
            f.write(f"  Report-only:             {ca['report_only']}\n")
            f.write(f"  With exclusions:         {ca['with_exclusions']}\n\n")
            for r in ca["policies"]:
                f.write(f"  [{r['state']}] {r['name']}\n")
                if r["has_mfa"]:
                    s = f" (strength: {r['strength']})" if r["strength"] else ""
                    f.write(f"    MFA enforced{s}\n")
                if r["exc_users_resolved"]:
                    f.write(f"    Excluded users: {', '.join(r['exc_users_resolved'])}\n")
                if r["exc_groups_count"]:
                    f.write(f"    Excluded groups: {r['exc_groups_count']}\n")
            f.write("\n")

        if ad:
            f.write("ADMIN MFA METHODS\n")
            f.write(f"  Admin accounts:          {ad['total']}\n")
            f.write(f"  Without MFA:             {ad['no_mfa']}\n")
            f.write(f"  Weak-only MFA:           {ad['only_weak']}\n")
            f.write(f"  Weak fallbacks:          {ad['has_weak']}\n\n")
            for a in ad["admins"]:
                cap = "MFA" if a["mfa"] else "NO MFA"
                ms = ", ".join(a["methods"]) or "none"
                wk = f"  ** weak: {', '.join(a['weak'])}" if a["weak"] else ""
                f.write(f"  {a['upn']}  [{cap}]  methods: {ms}{wk}\n")
            f.write("\n")

        if ct:
            trust = "Yes" if ct["mfa_trusted"] else "No"
            f.write("CROSS-TENANT MFA TRUST\n")
            f.write(f"  Guest MFA trusted:       {trust}\n")
            f.write(f"  Compliant device:        {'Yes' if ct['compliant'] else 'No'}\n")
            f.write(f"  Hybrid AADJ:             {'Yes' if ct['hybrid'] else 'No'}\n\n")

        if si:
            f.write("SIGN-IN LOG SAMPLE\n")
            f.write(f"  Sampled:                 {si['total']}\n")
            f.write(f"  Single-factor:           {si['single_factor']}\n")

    written.append(p)
    return written


# ── Summary banner ───────────────────────────────────────────────────────────

def print_summary(ud, ca, ad, ct, si, files):
    bar = "=" * 56
    print(f"\n{C.BD}{bar}{C.X}")
    print(f"{C.BD}  MFA AUDIT SUMMARY{C.X}")
    print(f"{C.BD}{bar}{C.X}")

    if ud:
        n = len(ud["gaps"])
        ag = sum(1 for g in ud["gaps"] if g["is_admin"])
        t = ud["total_members"]
        if n == 0:
            print(f"  {C.G}PASS{C.X}  MFA gaps:          0 / {t}")
        else:
            sv = C.R if ag else C.Y
            print(f"  {sv}GAP {C.X}  MFA gaps:          {n} / {t}  (admins: {ag})")

    if ca:
        iss = ca["report_only"] + ca["with_exclusions"]
        if iss == 0:
            print(f"  {C.G}PASS{C.X}  CA issues:         none")
        else:
            print(f"  {C.Y}WARN{C.X}  CA issues:         "
                  f"{ca['report_only']} report-only, "
                  f"{ca['with_exclusions']} exclusions")

    if ad:
        bad = ad["no_mfa"] + ad["only_weak"]
        if bad == 0:
            print(f"  {C.G}PASS{C.X}  Admin methods:     all strong")
        else:
            print(f"  {C.R}HIGH{C.X}  Admin methods:     "
                  f"{ad['no_mfa']} no MFA, {ad['only_weak']} weak-only")

    if ct:
        if ct["mfa_trusted"]:
            print(f"  {C.G}INFO{C.X}  Guest trust:       accepted")
        else:
            print(f"  {C.Y}WARN{C.X}  Guest trust:       not accepted")

    if si:
        if si["single_factor"] == 0:
            print(f"  {C.G}PASS{C.X}  Sign-in sample:    all MFA")
        else:
            print(f"  {C.Y}WARN{C.X}  Sign-in sample:    "
                  f"{si['single_factor']}/{si['total']} single-factor")

    print(f"{C.BD}{bar}{C.X}")
    if files:
        print(f"\n{C.BD}Output:{C.X}")
        for fp in files:
            print(f"  {C.CY}{fp}{C.X}")
    print()


# ── Main ─────────────────────────────────────────────────────────────────────

def main():
    ap = argparse.ArgumentParser(
        description="Entra ID MFA Configuration Auditor (read-only, via az rest)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Requires: az login + Graph permissions\n"
               "  User.Read.All, Policy.Read.All,\n"
               "  UserAuthenticationMethod.Read.All, AuditLog.Read.All",
    )
    ap.add_argument("-v", "--verbose", action="store_true",
                    help="detailed per-user/per-policy output on screen")
    ap.add_argument("-o", "--output-dir", default="./mfa_audit_output",
                    help="directory for CSV/TXT files (default: ./mfa_audit_output)")
    ap.add_argument("--skip-signins", action="store_true",
                    help="skip the sign-in log check (if AuditLog.Read.All is missing)")
    ap.add_argument("--no-color", action="store_true",
                    help="disable colored terminal output")
    args = ap.parse_args()

    if args.no_color or not sys.stdout.isatty():
        C.off()

    print(f"\n{C.BD}{C.M}  MFA AUDIT{C.X}  {C.DM}Entra ID MFA Configuration Auditor{C.X}")
    print(f"{C.DM}  Read-only Graph API checks via az rest{C.X}")
    tid, tname = tenant_banner()
    print(f"{C.DM}  {'─' * 50}{C.X}")

    # preliminary: Security Defaults
    sd = check_security_defaults()
    if sd is True:
        print(f"\n  {C.Y}NOTE{C.X}  Security Defaults is ENABLED — CA policies are overridden")
    elif sd is False and args.verbose:
        print(f"\n  {C.DM}Security Defaults: disabled (CA policies active){C.X}")

    # run all five checks
    ud, users_by_id = audit_users(args.verbose)
    if ud is None:
        users_by_id = {}

    ca = audit_ca(args.verbose, users_by_id)
    ad = audit_admin_methods(args.verbose)
    ct = audit_cross_tenant(args.verbose)
    si = audit_signins(args.verbose) if not args.skip_signins else None

    # save and summarize
    files = save(args.output_dir, ud, ca, ad, ct, si, tname)
    print_summary(ud, ca, ad, ct, si, files)


if __name__ == "__main__":
    main()
