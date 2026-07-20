"""
triage_agent.py
───────────────
Builds the correlated triage context string passed to the LLM.

Sections (never truncated):
  §0  Cross-source correlation pivots   ← NEW
  §1  Global attack timeline            ← NEW
  §2  Incident overview
  §3  Critical alerts
  §4  WAF / web attack detections
  §5  Confirmed suspicious EVTX events
  §6  Events requiring analysis
  §7  IOC cross-reference table         ← EXPANDED
  §8  Analysis instructions
  §9  Baseline normal activity          ← always last, dropped first if needed
"""

import json
import os
import re
from pathlib import Path

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]

# Maps sigma rule names to their primary EID for forensic field extraction
RULE_TO_EID = {
    # Brute force / logon
    "Failed Login":                              "4625",
    "Brute Force Login Attempt":                 "4625",
    "Potential Credential Brute Force":          "4625",
    "Multiple Failed Logins":                    "4625",
    "Explicit Credential Use":                   "4648",
    "Logon Using Explicit Credentials":          "4648",
    "Pass-the-Hash":                             "4624",
    "Pass-the-Hash Lateral Movement":            "4624",
    "Pass-the-Hash - NTLM Logon":                "4624",

    # Privilege / account
    "Admin Privilege Assigned":                  "4672",
    "Dangerous Privilege Assignment":            "4672",
    "Special Privileges Assigned":               "4672",
    "User Added to High-Privilege AD":           "4728",
    "Hidden Backdoor Account":                   "4726",
    "New User Account Created":                  "4720",

    # Process creation (EID 4688 / Sysmon 1)
    "Suspicious Process Creation":               "4688",
    "Office Application Spawning Shell":         "1",
    "Regsvr32 Spawning Suspicious Child":        "4688",
    "Executable Running From User-Writable":     "4688",
    "WMI Remote Process Creation":               "4688",
    "RDP Session Hijack via TSCON":              "4688",
    "WinRS Remote Shell Execution":              "4688",
    "ADFind Execution":                          "4688",
    "SharpHound/BloodHound":                     "4688",
    "nltest Domain Trust":                       "4688",
    "Network Share Discovery":                   "4688",
    "Rclone Data Exfiltration":                  "4688",
    "Certutil Malicious Use":                    "4688",
    "Suspicious Data Archiving":                 "4688",
    "ntdsutil IFM":                              "4688",
    "LSASS Dump via comsvcs.dll":                "4688",
    "Event Log Clearing via wevtutil":           "4688",
    "Shadow Copy Deletion":                      "4688",
    "Windows Defender Disabled via Command":     "4688",
    "Windows Firewall Disabled":                 "4688",
    "Impacket/PSExec Remote Service":            "7045",

    # PowerShell
    "PowerShell Script Block Logged":            "4104",
    "Malicious PowerShell Offensive":            "4104",
    "PowerShell Download Cradle":                "4104",
    "PowerShell AMSI Bypass":                    "4104",
    "PowerShell Mimikatz":                       "4104",
    "PowerShell Large Encoded":                  "4104",
    "PowerShell In-Memory .NET":                 "4104",
    "PowerShell Defender Disable":               "4104",
    "Windows Defender Disabled via Set-Mp":      "4104",
    "PowerShell History Cleared":                "4104",
    "PowerShell Timestomping":                   "4104",

    # AD / Credential
    "DCSync Attack":                             "4662",
    "DCSync Rights Granted":                     "5136",
    "DCShadow":                                  "5137",
    "AS-REP Roasting":                           "4768",
    "Kerberoasting Burst":                       "4769",
    "WDigest Plaintext Credential":              "4657",
    "LSASS Memory Access via Security Audit":    "4656",
    "Sysmon LSASS Memory Access":                "10",

    # Sysmon
    "Sysmon Process Tampering":                  "25",
    "Sysmon Remote Thread Injection":            "8",
    "Sysmon Named Pipe Created":                 "17",
    "Non-Network Process Making Outbound":       "3",
    "Unsigned DLL Loaded":                       "7",
    "Executable Written to Startup":             "11",

    # Persistence / Evasion
    "Scheduled Task with Encoded":               "4698",
    "Scheduled Task Created and Immediately":    "4699",
    "WMI Event Subscription Created":            "19",
    "Registry Run Key Persistence":              "4657",
    "Audit Policy Disabled":                     "4719",
    "Windows Defender Exclusion":                "5007",
    "Windows Defender Real-Time":                "3002",
    "Windows Firewall Any/Any Rule":             "2004",
    "Mimikatz Kernel Driver":                    "7045",

    # SMB / RDP / BITS
    "SMB Admin Share Access":                    "5140",
    "Remote Service/Task Creation via SMB":      "5145",
    "RDP Discovery Scan":                        "131",
    "RDP/Service Tunneling":                     "4688",
    "BITS Job Downloading":                      "59",
    "Bitsadmin Download":                        "4688",
    "Data Exfiltration Tools":                   "4688",

    # Events always suspicious
    "Security Log Cleared":                      "1102",
}


def _sev_score(sev: str) -> int:
    return {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}.get(
        sev.lower(), 0
    )


def _extract_eid(template: str) -> str:
    for part in template.split("|"):
        if part.startswith("EID="):
            return part[4:]
    return ""


def _rule_to_eid(rule_name: str) -> str:
    """Fuzzy-match rule name to its EID."""
    for fragment, eid in RULE_TO_EID.items():
        if fragment.lower() in rule_name.lower():
            return eid
    return ""


def _extract_forensic_fields(eid: str, metadata: dict) -> dict:
    ed = metadata.get("EventData", {})

    # TerminalServices events use UserData.EventXML instead of EventData
    if not ed:
        ud = metadata.get("UserData", {})
        if isinstance(ud, dict):
            for v in ud.values():
                if isinstance(v, dict):
                    ed = {k: val for k, val in v.items() if not k.startswith("#")}
                    break

    def g(field):
        v = ed.get(field, "")
        s = str(v).strip() if v is not None else ""
        return s if s not in ("", "-", "null", "None", "%%1796", "%%2304") else ""

    if eid in ("4625",):
        _SUBSTATUS = {
            "0xc000006a": "Wrong password",
            "0xc0000064": "Account does not exist",
            "0xc000006d": "Bad username or auth info",
            "0xc000006e": "Account restrictions",
            "0xc000006f": "Outside allowed logon hours",
            "0xc0000070": "Workstation restriction",
            "0xc0000071": "Expired password",
            "0xc0000072": "Account disabled",
            "0xc0000193": "Account expired",
            "0xc0000224": "Password must change at next logon",
            "0xc000015b": "Logon type not granted",
            "0xc0000234": "Account locked out",
        }
        raw_sub = g("SubStatus") or g("Status")
        failure = _SUBSTATUS.get(raw_sub.lower(), raw_sub) if raw_sub else ""
        return {k: v for k, v in {
            "Account":     g("TargetUserName"),
            "Source IP":   g("IpAddress"),
            "Workstation": g("WorkstationName"),
            "Logon Type":  g("LogonType"),
            "Failure":     failure,
        }.items() if v}

    if eid in ("4624",):
        return {k: v for k, v in {
            "Account":   g("TargetUserName"),
            "Source IP": g("IpAddress"),
            "Logon Type": g("LogonType"),
            "Auth":      g("AuthenticationPackageName"),
        }.items() if v}

    if eid in ("4648",):
        return {k: v for k, v in {
            "Subject":       g("SubjectUserName"),
            "Target User":   g("TargetUserName"),
            "Target Server": g("TargetServerName"),
        }.items() if v}

    if eid in ("4662", "5136", "5137"):
        return {k: v for k, v in {
            "Subject":    g("SubjectUserName"),
            "Object":     g("ObjectName") or g("ObjectDN"),
            "Access":     g("AccessMask"),
            "Properties": g("Properties") or g("AttributeLDAPDisplayName"),
            "Attribute":  g("AttributeLDAPDisplayName"),
            "Value":      g("AttributeValue")[:200] if g("AttributeValue") else "",
        }.items() if v}

    if eid in ("4688", "1"):
        return {k: v for k, v in {
            "Account":     g("SubjectUserName") or g("User"),
            "Process":     g("NewProcessName") or g("Image"),
            "Parent":      g("ParentProcessName") or g("ParentImage"),
            "CommandLine": g("CommandLine"),
        }.items() if v}

    if eid in ("4672",):
        return {k: v for k, v in {
            "Account":    g("SubjectUserName"),
            "Privileges": g("PrivilegeList"),
        }.items() if v}

    if eid in ("7045",):
        return {k: v for k, v in {
            "Service":  g("ServiceName"),
            "Path":     g("ServiceFileName"),
        }.items() if v}

    if eid in ("4104",):
        script = g("ScriptBlockText") or g("ScriptBlock") or g("Text")
        if script and len(script) > 10 and script not in ("$global:?",):
            return {"Script": script[:400]}
        return {}

    if eid in ("10",):
        return {k: v for k, v in {
            "Source":  g("SourceImage"),
            "Target":  g("TargetImage"),
            "Access":  g("GrantedAccess"),
        }.items() if v}

    if eid in ("3",):
        return {k: v for k, v in {
            "Process":   g("Image"),
            "Dest IP":   g("DestinationIp"),
            "Dest Port": g("DestinationPort"),
        }.items() if v}

    if eid in ("1102",):
        return {k: v for k, v in {
            "Cleared by": g("SubjectUserName"),
        }.items() if v}

    if eid in ("4698",):
        return {k: v for k, v in {
            "Subject":  g("SubjectUserName"),
            "Task":     g("TaskName"),
            "Content":  (g("TaskContent") or "")[:300],
        }.items() if v}

    if eid in ("4720",):
        return {k: v for k, v in {
            "Created by":  g("SubjectUserName"),
            "New Account": g("TargetUserName"),
            "Domain":      g("TargetDomainName"),
        }.items() if v}

    if eid in ("4728", "4732", "4756"):
        return {k: v for k, v in {
            "Added by": g("SubjectUserName"),
            "Member":   g("MemberName") or g("MemberSid"),
            "Group":    g("TargetUserName"),
        }.items() if v}

    if eid in ("4769",):
        return {k: v for k, v in {
            "Service":    g("TargetUserName"),
            "Encryption": g("TicketEncryptionType"),
            "Client IP":  g("IpAddress"),
        }.items() if v}

    if eid in ("8",):
        return {k: v for k, v in {
            "Source":   g("SourceImage"),
            "Target":   g("TargetImage"),
            "Function": g("StartFunction"),
        }.items() if v}

    if eid in ("17",):
        return {k: v for k, v in {
            "Pipe":    g("PipeName"),
            "Process": g("Image"),
        }.items() if v}

    # TerminalServices-LocalSessionManager: RDP session events
    if eid in ("21", "22", "23", "24", "25"):
        return {k: v for k, v in {
            "Account":    g("User"),
            "Source IP":  g("Address"),
            "Session":    g("SessionID"),
        }.items() if v}

    # TerminalServices-RemoteConnectionManager: pre-auth RDP connection
    if eid in ("1149",):
        return {k: v for k, v in {
            "Account":  g("Param1") or g("User"),
            "Domain":   g("Param2"),
            "Source IP": g("Param3") or g("Address"),
        }.items() if v}

    return {}


GENERIC_BENIGN_PATTERNS = {
    "windows update", "microsoft antimalware", "volume shadow audit",
    "application error", "application hang", "windows error reporting",
    "service control manager", "kernel-general", "kernel-power",
    "disk", "ntfs", "user logoff", "account was logged off",
    "account logged off", "logoff event",
}

# Behaviors the RCA must address by name — mapped to the rule fragments that evidence them.
# Keywords are matched with word boundaries (see _behavior_matches) to prevent substring
# false positives (e.g. "rdp" must not match inside "passwordpolicy").
BEHAVIOR_SIGNATURES = {
    "Remote Execution via PsExec":        ["psexesvc", "psexec", "impacket"],
    "Remote Administration via WinRM":    ["wsmprovhost", "winrm", "evil-winrm"],
    "RDP Remote Desktop Access":          [" rdp ", "rdp session", "rdp logon",
                                           "remoteinteractive", "logon type 10",
                                           "remote desktop"],
    "Active Directory Reconnaissance":    ["adrecon", "sharphound", "bloodhound",
                                           "adfind", "nltest"],
    "Remote Tool Deployment":             ["w.exe", "wvspbind", "remote tool"],
    "Defense Evasion / Cleanup":          ["anti-forensic", "log cleared",
                                           "audit log cleared", "wevtutil",
                                           "event log clear", "file deletion of executables"],
    "Credential Dumping":                 ["lsass", "dcsync", "ntdsutil",
                                           "comsvcs", "mimikatz"],
    "Data Exfiltration":                  ["rclone", "megasync", "exfiltration",
                                           "archive"],
    "Ransomware / Shadow Copy Deletion":  ["shadow copy", "vssadmin", "ransomware",
                                           "shadowcopy"],
    "Scheduled Task Persistence":         ["scheduled task", "schtasks"],
    "Firewall Rule Modification":         ["firewall rule", "any/any",
                                           "netsh advfirewall"],
    "PowerShell Offensive Framework":     ["amsi bypass", "powershell download",
                                           "download cradle", "invoke-expression",
                                           "malicious powershell", "encoded command",
                                           "iex with webclient"],
}


def _behavior_matches(haystack: str, keywords: list) -> bool:
    """
    Match behavior keywords against a haystack (rule name + description).
    Multi-word phrases use plain substring match (spaces act as natural boundary).
    Single-word keywords use non-alphanumeric boundary check to avoid matching
    them as substrings inside longer words (e.g. 'rdp' inside 'passwordpolicy').
    """
    for kw in keywords:
        if " " in kw or "." in kw:
            # Multi-word / extension: plain substring is safe
            if kw in haystack:
                return True
        else:
            # Single token: require non-alphanumeric on both sides
            if re.search(r'(?<![a-z0-9])' + re.escape(kw) + r'(?![a-z0-9])', haystack):
                return True
    return False


def is_benign_hit(hit: dict) -> bool:
    return any(p in hit.get("rule_name", "").lower() for p in GENERIC_BENIGN_PATTERNS)


def _section_top_behaviors(sigma_hits: list, templates: list) -> str:
    """§B — Top observed behaviors, pre-computed for the LLM.

    Identifies WHAT actually happened (not just which rule fired) so the
    LLM is anchored to real evidence before generating the RCA narrative.
    """
    observed: dict = {}  # behavior_label -> list of evidencing rule names

    all_text_sources = []
    for h in sigma_hits:
        name = h.get("rule_name", "").lower()
        desc = h.get("description", "").lower()
        all_text_sources.append((name + " " + desc, h.get("rule_name", "")))

    for haystack, rule_name in all_text_sources:
        for behavior, keywords in BEHAVIOR_SIGNATURES.items():
            if _behavior_matches(haystack, keywords):
                if behavior not in observed:
                    observed[behavior] = []
                if rule_name and rule_name not in observed[behavior]:
                    observed[behavior].append(rule_name)

    if not observed:
        return ""

    lines = ["=== §B TOP OBSERVED BEHAVIORS (PRE-ANALYSIS) ===\n\n"]
    lines.append(
        "The following ACTUAL BEHAVIORS were observed in the evidence.\n"
        "These must drive the RCA narrative — not generic technique names.\n"
        "Address each confirmed behavior in the executive summary.\n\n"
    )

    # Categorise into the 3 mandatory RCA questions
    exec_behaviors = [b for b in observed if any(k in b.lower() for k in
        ["psexec","winrm","rdp","tool deployment","powershell"])]
    access_behaviors = [b for b in observed if any(k in b.lower() for k in
        ["rdp","winrm","psexec","recon","reconnaissance"])]
    objective_behaviors = [b for b in observed if any(k in b.lower() for k in
        ["recon","credential","exfil","ransomware","shadow","firewall","persistence","cleanup"])]

    lines.append("  QUESTION 1 — What was executed / how was the attack carried out?\n")
    if exec_behaviors:
        for b in exec_behaviors:
            rules_str = ", ".join(observed[b][:2])
            lines.append(f"    ✓ {b}\n      Evidenced by: {rules_str}\n")
    else:
        lines.append("    (no specific execution behavior detected)\n")
    lines.append("\n")

    lines.append("  QUESTION 2 — How was remote access obtained?\n")
    if access_behaviors:
        for b in access_behaviors:
            rules_str = ", ".join(observed[b][:2])
            lines.append(f"    ✓ {b}\n      Evidenced by: {rules_str}\n")
    else:
        lines.append("    (no remote access method directly confirmed)\n")
    lines.append("\n")

    lines.append("  QUESTION 3 — What was the attacker trying to collect or accomplish?\n")
    if objective_behaviors:
        for b in objective_behaviors:
            rules_str = ", ".join(observed[b][:2])
            lines.append(f"    ✓ {b}\n      Evidenced by: {rules_str}\n")
    else:
        lines.append("    (no clear objective behavior detected)\n")
    lines.append("\n")

    lines.append("  ALL OBSERVED BEHAVIORS:\n")
    for behavior, rules in sorted(observed.items()):
        lines.append(f"    [{behavior}]  ←  {', '.join(rules[:3])}\n")
    lines.append("\n")

    return "".join(lines)


# ────────────────────────────────────────────────────────────────────────────
# SECTION BUILDERS
# ────────────────────────────────────────────────────────────────────────────

def _section_pivots(pivots: list) -> str:
    """§0 — Cross-source correlation pivots."""
    if not pivots:
        return ""
    lines = ["=== §0 CROSS-SOURCE CORRELATIONS (HIGHEST PRIORITY) ===\n\n"]
    lines.append(
        "The following IOCs were observed across MULTIPLE log sources.\n"
        "Each pivot links a web-tier event to a host-tier event — "
        "confirming the attacker moved from one layer to the other.\n\n"
    )
    # Show WEB_TO_HOST and CRED_REUSE in full (highest forensic value)
    # Show LATERAL_CHAIN summarised to avoid token bloat when there are many
    lateral = [p for p in pivots if p.get("pivot_type") == "LATERAL_CHAIN"]
    other   = [p for p in pivots if p.get("pivot_type") != "LATERAL_CHAIN"]

    for p in other:
        sources_str = " → ".join(s.upper() for s in p["sources"])
        lines.append(
            f"  PIVOT [{p['pivot_type']}]\n"
            f"    IOC:     {p['ioc_type']} = {p['ioc_value']}\n"
            f"    Sources: {sources_str}\n"
            f"    Rules:   {', '.join(p['rule_names'])}\n"
            f"    Meaning: {p['description']}\n\n"
        )

    if lateral:
        # Show first 5 in full, summarise the rest
        for p in lateral[:5]:
            sources_str = " → ".join(s.upper() for s in p["sources"])
            lines.append(
                f"  PIVOT [LATERAL_CHAIN]\n"
                f"    IOC:     {p['ioc_type']} = {p['ioc_value']}\n"
                f"    Sources: {sources_str}\n"
                f"    Rules:   {', '.join(p['rule_names'])}\n"
                f"    Meaning: {p['description']}\n\n"
            )
        if len(lateral) > 5:
            remaining_ips = ", ".join(
                p["ioc_value"] for p in lateral[5:]
            )
            lines.append(
                f"  PIVOT [LATERAL_CHAIN] — {len(lateral)-5} additional IPs "
                f"observed moving between hosts:\n"
                f"    IPs: {remaining_ips}\n\n"
            )

    return "".join(lines)


def _section_timeline(timeline: list, pivots: list = None) -> str:
    """§1 — Global attack timeline with [WAF]/[EVTX]/[DNS] source labels.

    Each entry is one sigma rule firing, showing:
      [SRC] timestamp  [SEVERITY] conf=N.NN  Rule Name  (MITRE)  — host/IP
    Pivot-linked IOC values are annotated with ★ to highlight chain events.
    """
    if not timeline:
        return ""

    # Build set of pivot IOC values for annotation
    pivot_iocs = set()
    for p in (pivots or []):
        pivot_iocs.add(str(p.get("ioc_value","")).lower())

    lines = ["=== §1 GLOBAL ATTACK TIMELINE ===\n\n"]
    lines.append(
        "  Format: [SOURCE] timestamp  [SEVERITY] conf  Rule Name  (MITRE)  — host\n"
        "  ★ = IOC linked by cross-source pivot (see §0)\n\n"
    )

    high_plus = [e for e in timeline
                 if e.get("severity","").upper() in ("CRITICAL","HIGH")]
    entries = high_plus if high_plus else timeline[:40]

    for e in entries:
        ts      = (e.get("ts") or "unknown")[:19]
        label   = e.get("label","[EVTX]")
        sev     = e.get("severity","?")
        name    = e.get("name","?")
        tech    = e.get("technique","")
        conf    = e.get("confidence", 0)
        systems = [s for s in e.get("systems",[]) if s and s != "unknown"]
        esrcs   = e.get("event_sources", [])

        # Check if any IOC in this hit matches a pivot
        hit_iocs = set()
        # Pull IPs from systems if they look like IPs
        for s in systems:
            if re.match(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', s):
                hit_iocs.add(s.lower())
        is_pivot_linked = bool(hit_iocs & pivot_iocs)
        star = " ★" if is_pivot_linked else ""

        conf_str = f"{conf:.2f}" if isinstance(conf, float) else str(conf)
        line = f"  {label} {ts}  [{sev:8}] {conf_str}  {name}{star}"
        if tech:
            line += f"  ({tech})"
        if systems:
            line += f"  — {', '.join(systems[:2])}"
        lines.append(line + "\n")

    lines.append("\n")
    return "".join(lines)


def _section_overview(sigma_hits: list, total_events: int,
                      total_groups: int) -> str:
    """§2 — Incident overview."""
    critical_hits = [h for h in sigma_hits
                     if h.get("severity","").lower() in ("critical","high")]
    source_types = set()
    for h in sigma_hits:
        src = h.get("source","chainsaw")
        if src == "scenario_engine":  source_types.add("behavioral")
        elif src == "sigma_lite":     source_types.add("custom_rule")
        elif src in ("waf","dns"):    source_types.add(src)
        else:                         source_types.add("chainsaw")

    if len(source_types) >= 3:     auto_conf = "CONFIRMED"
    elif len(source_types) == 2:   auto_conf = "PROBABLE"
    elif critical_hits:            auto_conf = "POSSIBLE"
    else:                          auto_conf = "UNKNOWN"

    return (
        "=== §2 INCIDENT OVERVIEW ===\n\n"
        f"  Log events total  : {total_events:,}\n"
        f"  Event patterns    : {total_groups}\n"
        f"  Critical alerts   : {len(critical_hits)}\n"
        f"  Attack confirmed  : {'YES' if critical_hits else 'REQUIRES ANALYSIS'}\n"
        f"  Detection sources : {len(source_types)} "
        f"({', '.join(sorted(source_types)) or 'none'})\n"
        f"  Auto confidence   : {auto_conf}\n\n"
    )


def _section_critical_alerts(sigma_hits: list) -> str:
    """§3 — Critical and high-severity sigma hits."""
    crit = [h for h in sigma_hits
            if h.get("severity","").lower() in ("critical","high")
            and not is_benign_hit(h)]
    if not crit:
        return ""
    lines = ["=== §3 CRITICAL ALERTS ===\n\n"]
    for h in sorted(crit, key=lambda x: -x.get("confidence", 0)):
        src = h.get("source","unknown")
        src_label = {
            "scenario_engine": "Behavioral Correlation Engine",
            "sigma_lite":      "KPMG Rule",
            "waf":             "WAF Detection",
            "dns":             "DNS Detection",
        }.get(src, "KPMG Rule")
        conf     = h.get("confidence", 0)
        conf_str = f"{conf:.0%}" if isinstance(conf, float) else "HIGH"
        ms       = h.get("milestones", [])
        lines.append(
            f"  ALERT: {h['rule_name']}\n"
            f"  Severity   : {h['severity'].upper()}\n"
            f"  Confidence : {conf_str}\n"
            f"  Source     : {src_label}\n"
            f"  Technique  : {h.get('technique','Unknown')}\n"
            f"  Systems    : {', '.join(h.get('systems',[]))}\n"
            f"  Hits       : {h.get('count',0)}\n"
        )
        if h.get("description"):
            lines.append(f"  What it means: {h['description']}\n")
        if ms:
            lines.append(f"  Attack stages: {' → '.join(ms)}\n")
        if h.get("time_span"):
            lines.append(f"  Time span  : {h['time_span']}\n")
        # Show first_seen / last_seen if available
        if h.get("first_seen") and h.get("last_seen"):
            lines.append(f"  First seen : {h['first_seen']}\n")
            lines.append(f"  Last seen  : {h['last_seen']}\n")
        # Show usernames from this specific hit
        if h.get("usernames"):
            all_u = h["usernames"]
            suffix = f"  (+{len(all_u)-20} more)" if len(all_u) > 20 else ""
            lines.append(f"  Accounts   : {', '.join(all_u[:20])}{suffix}\n")
        # Show source IPs from this hit (skip private/internal IPs)
        _all_ips = (h.get("host_ips",[]) + h.get("src_ips",[]) + h.get("ips",[]))
        _uniq_ips = list(dict.fromkeys(
            ip for ip in _all_ips if ip and not _is_private_ip(ip)
        ))
        if _uniq_ips:
            suffix = f"  (+{len(_uniq_ips)-20} more)" if len(_uniq_ips) > 20 else ""
            lines.append(f"  Source IPs : {', '.join(_uniq_ips[:20])}{suffix}\n")
        # Show cmdline / ScriptBlockText evidence — the actual malicious content
        for cmd in h.get("cmdlines",[])[:5]:
            if cmd and len(cmd.strip()) > 10:
                lines.append(f"  Evidence   : {cmd.strip()[:500]}\n")
        # Also try to extract ScriptBlockText from sample_raw (for chainsaw hits)
        _raw = h.get("sample_raw","")
        if _raw and "ScriptBlock" not in str(h.get("cmdlines",[])):
            _m = re.search(r'"ScriptBlockText"\s*:\s*"((?:[^"\\]|\\.){10,})', _raw)
            if _m:
                _sbt = (_m.group(1)
                        .replace("\\r\\n","\n").replace("\\n","\n")
                        .replace('\\"','"'))[:350]
                if _sbt.strip():
                    lines.append(f"  ScriptBlock: {_sbt.strip()}\n")
        lines.append("\n")
    return "".join(lines)


def _section_waf(templates: list) -> str:
    """§4 — WAF attack detections."""
    waf_attacks = []
    for t in templates:
        tmpl = t.get("template","")
        if not tmpl.startswith("waf|"):
            continue
        parts   = {p.split("=")[0]: p.split("=")[1]
                   for p in tmpl.split("|")[1:] if "=" in p}
        attack  = parts.get("ATTACK","none")
        method  = parts.get("METHOD","?")
        status  = parts.get("STATUS","?")
        sev     = t.get("top_severity","info")
        count   = t.get("count",0)
        meta    = t.get("sample_metadata",{}) or {}
        src_ip  = meta.get("src_ip","")
        uri     = meta.get("uri","")[:120]
        first   = t.get("first_seen","?")

        if attack != "none" or sev in ("critical","high","medium"):
            waf_attacks.append(
                f"  ATTACK: {attack.upper()} via {method} → HTTP {status}\n"
                f"  Count  : {count}  First: {first}\n"
                f"  Sev    : {sev.upper()}\n"
                + (f"  Src IP : {src_ip}\n" if src_ip else "")
                + (f"  URI    : {uri}\n" if uri else "")
                + "\n"
            )
    if not waf_attacks:
        return ""
    return "=== §4 WEB ATTACK DETECTIONS ===\n\n" + "".join(waf_attacks)


def _section_confirmed_events(templates: list, sigma_by_eid: dict,
                              sigma_hits: list = None) -> tuple:
    """§5 — Confirmed suspicious EVTX events (matched by sigma rule)."""
    ABSOLUTE_EIDS = {"1102","4104","4720","7045","4698","4662","5136",
                     "5137","5141","5140","5145","4657","4719","4728",
                     "4732","4756","4726","4699","25","8","10","17"}
    EID_NAMES = {
        "4624":"Successful Logon","4625":"Failed Logon",
        "4648":"Logon with Explicit Credentials",
        "4662":"DS Object Access (DCSync)","4672":"Special Privileges Assigned",
        "4688":"Process Creation","4698":"Scheduled Task Created",
        "4699":"Scheduled Task Deleted","4719":"Audit Policy Changed",
        "4720":"User Account Created","4726":"User Account Deleted",
        "4728":"Member Added to Global Group","4732":"Member Added to Local Group",
        "4756":"Member Added to Universal Group",
        "4657":"Registry Value Modified",
        "4769":"Kerberos Service Ticket","4776":"NTLM Authentication",
        "5007":"Defender Config Changed","5136":"AD Object Modified",
        "5137":"AD Object Created","5140":"Network Share Accessed",
        "5145":"Network Share Object Accessed","7045":"New Service",
        "1102":"Security Audit Log Cleared","4104":"PowerShell Script Block",
        "1":"Sysmon Process Creation","3":"Sysmon Network Connection",
        "7":"Sysmon Image Loaded","8":"Sysmon Remote Thread",
        "10":"Sysmon Process Access","11":"Sysmon File Created",
        "17":"Sysmon Named Pipe","19":"Sysmon WMI Filter",
        "25":"Sysmon Process Tampering","59":"BITS Job","131":"RDP Connection",
    }
    confirmed = []
    requires_analysis = []
    baseline = []

    for t in templates:
        tmpl = t.get("template","")
        if not tmpl.startswith("evtx|"):
            continue
        eid   = _extract_eid(tmpl)
        sev   = t.get("top_severity","info")
        count = t.get("count",0)
        first = t.get("first_seen","?")
        last  = t.get("last_seen","?")
        meta  = t.get("sample_metadata",{}) or {}
        sys   = meta.get("Computer","unknown")
        name  = EID_NAMES.get(eid, f"Event {eid}")
        forensic = _extract_forensic_fields(eid, meta) if meta else {}
        # Gap 3 fix: augment with all-event IOC fields from the matching sigma hit
        # (the template has only one sample; sigma_lite tracked IPs/users across all hits)
        if eid in sigma_by_eid:
            _sh = sigma_by_eid[eid]
            if _sh.get("host_ips"):
                all_ips = _sh["host_ips"]
                suffix = f" (+{len(all_ips)-20} more)" if len(all_ips) > 20 else ""
                forensic.setdefault("Source IPs (all)", ", ".join(all_ips[:20]) + suffix)
            if _sh.get("usernames"):
                all_u = _sh["usernames"]
                suffix = f" (+{len(all_u)-20} more)" if len(all_u) > 20 else ""
                forensic.setdefault("Accounts (all)", ", ".join(all_u[:20]) + suffix)
            if _sh.get("cmdlines"):
                forensic.setdefault("Commands", " | ".join(c[:500] for c in _sh["cmdlines"][:5]))
        fstr = ""
        if forensic:
            fstr = "  Forensics:\n" + "".join(
                f"    {k}: {v}\n" for k,v in forensic.items()
            )

        if eid in ABSOLUTE_EIDS or eid in sigma_by_eid:
            matched_rule = sigma_by_eid.get(eid,{}).get("rule_name","Always suspicious")
            confirmed.append(
                f"  EVENT: {name} (EID={eid})\n"
                f"  Count : {count}  {first} → {last}\n"
                f"  System: {sys}\n"
                f"  Rule  : {matched_rule}\n"
                f"{fstr}\n"
            )
        elif sev in ("critical","high","medium"):
            requires_analysis.append(
                f"  EVENT: {name} (EID={eid})\n"
                f"  Count : {count}  Sev: {sev.upper()}\n"
                f"  System: {sys}\n"
                f"{fstr}\n"
            )
        else:
            baseline.append(f"  {name} (EID={eid}): {count}x\n")

    # Augment §5 with actual PowerShell script content from all sigma hits
    ps_scripts = []
    for h in (sigma_hits or list(sigma_by_eid.values())):
        raw = h.get("sample_raw","")
        if not raw:
            continue
        # Extract ScriptBlockText from the sigma hit JSON
        # Chainsaw wraps hits: {"document":{"data":{"Event":{"EventData":{...}}}}}
        script = ""
        m = re.search(r'"ScriptBlockText"\s*:\s*"((?:[^"\\]|\\.){10,})', raw)
        if m:
            # Grab up to 400 chars, stopping at an unescaped quote
            raw_val = m.group(1)
            # Unescape common sequences
            script = (raw_val
                      .replace("\\r\\n", "\n")
                      .replace("\\n", "\n")
                      .replace("\\t", " ")
                      .replace('\\"', '"'))[:400]
        if script.strip() and script.strip() not in ("$global:?", "prompt", "$null"):
            rule = h.get("rule_name","")
            sev  = h.get("severity","").upper()
            sys  = (h.get("systems") or ["unknown"])[0]
            ps_scripts.append(
                f"  POWERSHELL SCRIPT [{sev}] — {rule}\n"
                f"  System : {sys}\n"
                f"  Content: {script.strip()[:300]}\n\n"
            )

    out = ""
    if confirmed or ps_scripts:
        out += "=== §5 CONFIRMED SUSPICIOUS EVENTS ===\n\n"
        out += "".join(confirmed)
        if ps_scripts:
            out += "  --- PowerShell Script Block Evidence ---\n\n"
            out += "".join(ps_scripts[:5])
    if requires_analysis:
        out += "=== §6 EVENTS REQUIRING ANALYSIS ===\n\n" + "".join(requires_analysis)
    return out, baseline


_SKIP_IPS   = {"-","::1","127.0.0.1","0.0.0.0","255.255.255.255","","None","null"}
_SKIP_USERS = {"system","local service","network service","anonymous logon",
               "-","","null","none"}
_IP_RE = re.compile(
    r'\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}'
    r'(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b'
)


def _is_private_ip(ip: str) -> bool:
    """Return True if IP is RFC1918 / loopback / link-local (never shown in output)."""
    try:
        parts = list(map(int, ip.split(".")))
        if len(parts) != 4:
            return False
        a, b = parts[0], parts[1]
        if a == 10:                          return True   # 10.0.0.0/8
        if a == 172 and 16 <= b <= 31:       return True   # 172.16.0.0/12
        if a == 192 and b == 168:            return True   # 192.168.0.0/16
        if a == 127:                         return True   # loopback
        if a == 169 and b == 254:            return True   # link-local
        return False
    except (ValueError, AttributeError):
        return False


def _is_plausible_ip(ip: str) -> bool:
    """
    Reject IPs that are clearly not attacker/host IPs:
    version numbers (1.0.0.0, 3.1.0.0), network addresses (.0 last octet),
    broadcast (.255 last octet), IANA reserved first octet 0/1, private ranges.
    Called only on raw-scan extracted IPs — structured fields bypass this.
    """
    try:
        parts = list(map(int, ip.split(".")))
        if len(parts) != 4:
            return False
        a, b, c, d = parts
        if _is_private_ip(ip):              # never show private IPs
            return False
        if d == 0 or d == 255:              # network/broadcast address
            return False
        if a < 2:                           # 0.x and 1.x are IANA reserved
            return False
        if a == 255:                        # broadcast
            return False
        if 224 <= a <= 239:                 # multicast
            return False
        if a >= 240:                        # reserved
            return False
        if b == 0 and c == 0:              # version-number-like patterns
            return False
        return True
    except (ValueError, AttributeError):
        return False


def _section_ioc_table(sigma_hits: list, templates: list,
                        pivots: list = None) -> str:
    """§7 — IOC cross-reference table.
    Pulls from:
      1. Sigma hit structured IOC fields (src_ips, host_ips, usernames, hostnames, domains)
      2. Correlation pivot records (attacker IPs with pivot context)
      3. Template EventData fields
    """
    seen: dict = {}   # key → index in iocs (allows priority upgrades)
    iocs = []

    def _add(ioc_type, value, context, priority=5):
        if not value:
            return
        value = str(value).strip()
        if not value or value in ("-",""):
            return
        if ioc_type == "IP" and (value in _SKIP_IPS or _is_private_ip(value)):
            return
        if ioc_type == "USERNAME":
            if value.endswith("$") or value.lower() in _SKIP_USERS:
                return
        key = f"{ioc_type}:{value.lower()}"
        if key not in seen:
            seen[key] = len(iocs)
            iocs.append((priority, ioc_type, value, context))
        elif priority < iocs[seen[key]][0]:
            # Upgrade to better (lower number = higher importance) priority
            idx = seen[key]
            iocs[idx] = (priority, ioc_type, value, context)

    # ── 1. Correlation pivots (highest priority — rich context) ─────────────
    _internal_prefixes = ("10.","172.","192.168.","169.254.","127.")
    for p in (pivots or []):
        ptype = p.get("pivot_type","")
        ioval = p.get("ioc_value","")
        iotyp = p.get("ioc_type","IP")
        srcs  = " + ".join(s.upper() for s in p.get("sources",[]))
        rules = ", ".join(p.get("rule_names",[])[:2])
        ctx   = f"{ptype} pivot ({srcs}): {rules}"
        # LATERAL_CHAIN internal IPs are logged network hops, not external attackers
        # — give them lower priority so external attacker IPs get the top slots
        if (ptype == "LATERAL_CHAIN" and iotyp == "IP"
                and any(ioval.startswith(pfx) for pfx in _internal_prefixes)):
            _add(iotyp, ioval, ctx, priority=3)
        else:
            _add(iotyp, ioval, ctx, priority=1)

    # ── 1b. IPs and actors from true RDP session rules (attacker source candidates)
    # Only match rules specifically about RDP sessions (not generic "Network Logon")
    # to avoid flooding with hundreds of internal 192.168.1.x corporate IPs.
    _RDP_RULE_KEYWORDS = ("rdp session","rdp logon","remote desktop",
                          "terminal","localses","remoteconnection")
    _internal_rdp = ("172.","10.","127.","169.254.")

    for h in sigma_hits:
        rule_l = h.get("rule_name","").lower()
        if not any(k in rule_l for k in _RDP_RULE_KEYWORDS):
            continue
        rule_name = h.get("rule_name","")

        # Non-internal source IPs → priority=1 (attacker candidate sources)
        for ip in h.get("host_ips",[]) + h.get("ips",[]):
            if not any(ip.startswith(p) for p in _internal_rdp) \
                    and ip not in ("LOCAL","-","") and _is_plausible_ip(ip):
                _add("IP", ip, f"SUSPICIOUS RDP source — {rule_name}", priority=1)

        # All session usernames → priority=3 (on compromised host, not necessarily attackers)
        # NOTE: chainsaw aggregates all events per rule so we cannot reliably pair
        # individual users with individual source IPs from the rule-level summary.
        # The LLM instructions tell it to treat these as session victims, not attackers.
        for u in h.get("usernames",[]):
            bare = u.split("\\")[-1] if "\\" in u else u
            _add("USERNAME", bare,
                 f"RDP session on compromised host — {rule_name}",
                 priority=3)

    # ── 2. Sigma hit structured fields (harvested at rule-fire time) ──────────
    for h in sigma_hits:
        rule = h.get("rule_name","")
        sev  = h.get("severity","").upper()
        tag  = f"{rule} [{sev}]"

        for ip in h.get("src_ips",[]):
            _add("IP", ip, f"WAF attacker — {tag}", priority=2)
        for ip in h.get("host_ips",[]):
            _add("IP", ip, f"Logon source — {tag}", priority=2)
        # Only add IPs from high/critical hits to avoid flooding with normal RDP sources
        if h.get("severity","").lower() in ("critical","high"):
            for ip in h.get("ips",[]):
                if _is_plausible_ip(ip):
                    _add("IP", ip, f"Logon source — {tag}", priority=3)
        for u in h.get("usernames",[]):
            bare = u.split("\\")[-1] if "\\" in u else u
            # RDP session hits treated as high-value — keep priority 2
            sev_l = h.get("severity","").lower()
            uprio = 2 if sev_l in ("critical","high","medium") else 3
            _add("USERNAME", bare, tag, priority=uprio)
        for h_name in h.get("hostnames",[]):
            if h_name.lower() not in ("attacker-pc","unknown"):
                _add("HOSTNAME", h_name, tag, priority=3)
        for dom in h.get("domains",[]):
            _add("DOMAIN", dom, f"DNS query — {tag}", priority=2)
        # CommandLine snippets for key attacker tools
        for cmd in h.get("cmdlines",[]):
            cmd_l = cmd.lower()
            if any(t in cmd_l for t in
                   ("rclone","mimikatz","sharphound","ntdsutil","comsvcs",
                    "vssadmin","wevtutil","bloodhound","invoke-","adrecon",
                    "psexec","wsmprovhost","w.exe","wvspbind","remove-item",
                    "-enc ","-encodedcommand","iex ","downloadstring")):
                _add("CMDLINE", cmd[:500], tag, priority=4)
        # Notable executables from rule name
        rule_l = rule.lower()
        for exe in ("psexesvc.exe","wsmprovhost.exe","w.exe","wvspbind.exe",
                    "adrecon","sharphound","bloodhound","rclone.exe"):
            if exe in rule_l:
                _add("EXECUTABLE", exe, f"Rule match: {rule}", priority=2)

    # ── 3. Raw JSON scan of sample_raw (backwards compat) ────────────────────
    for h in sigma_hits:
        raw = h.get("sample_raw","")
        if not raw:
            continue
        rule = h.get("rule_name","")
        for ip in _IP_RE.findall(raw):
            if ip not in _SKIP_IPS and _is_plausible_ip(ip):
                _add("IP", ip, rule, priority=4)
        for m in re.finditer(
            r'"(?:SubjectUserName|TargetUserName|User)"\s*:\s*"([^"$]{2,30})"',
            raw, re.IGNORECASE
        ):
            u = m.group(1).strip()
            if u.lower() not in _SKIP_USERS:
                _add("USERNAME", u, rule, priority=4)

    # ── 4. Template EventData fields ──────────────────────────────────────────
    _NOTABLE_EXES = {
        "psexesvc.exe", "wsmprovhost.exe", "w.exe", "wvspbind.exe",
        "adrecon.ps1", "sharphound.exe", "bloodhound.exe", "adfind.exe",
        "mimikatz.exe", "rubeus.exe", "rclone.exe", "ntdsutil.exe",
        "vssadmin.exe", "wevtutil.exe", "nltest.exe", "net.exe",
        "net1.exe", "whoami.exe", "ipconfig.exe", "systeminfo.exe",
    }
    for t in templates:
        meta = t.get("sample_metadata",{}) or {}
        ed   = meta.get("EventData",{}) or {}
        tmpl = t.get("template","")
        eid  = _extract_eid(tmpl)
        src  = meta.get("src_ip","")
        if src: _add("IP", src, f"WAF src_ip (EID={eid})", priority=3)
        for field in ("IpAddress","DestinationIp"):
            ip = str(ed.get(field,"")).strip()
            if ip not in _SKIP_IPS and ip:
                _add("IP", ip, f"EID={eid} logon source", priority=3)
        for field in ("SubjectUserName","TargetUserName","User"):
            u = str(ed.get(field,"")).strip()
            # strip domain prefix — capture both bare and domain-prefixed
            bare = u.split("\\")[-1] if "\\" in u else u
            if bare and not bare.endswith("$") and bare.lower() not in _SKIP_USERS:
                _add("USERNAME", bare, f"EID={eid} ({field})", priority=3)
                if "\\" in u:  # also record full domain\user for context
                    _add("USERNAME", u, f"EID={eid} domain account", priority=3)
        host = meta.get("Computer","")
        if host and host.lower() not in ("unknown",""):
            _add("HOSTNAME", host, f"EID={eid}", priority=4)
        for field in ("Image","NewProcessName","ProcessName"):
            img = str(ed.get(field,"")).strip()
            if not img:
                continue
            exe_name = img.split("\\")[-1].lower()
            if exe_name in _NOTABLE_EXES:
                _add("EXECUTABLE", img.split("\\")[-1], f"EID={eid} notable process", priority=2)
            elif img and "\\windows\\" not in img.lower() and "\\program files\\" not in img.lower():
                _add("FILEPATH", img, f"EID={eid} process", priority=5)
        # Extract accounts referenced in CommandLine (e.g. /user:PNLMAADMIN)
        cmdline = str(ed.get("CommandLine","")).strip()
        if cmdline:
            for m in re.finditer(
                r'(?:/user:|\\\\[^\\]+\\|runas.*?/user:|net\s+use.*?\s)([A-Za-z0-9_\-\.]+)',
                cmdline, re.IGNORECASE
            ):
                candidate = m.group(1).strip()
                if (len(candidate) >= 3 and not candidate.endswith("$")
                        and candidate.lower() not in _SKIP_USERS):
                    _add("USERNAME", candidate, f"EID={eid} cmdline account", priority=3)

    if not iocs:
        return ""

    # Sort by priority then type order within priority, then value
    type_order = {"IP":0,"USERNAME":1,"HOSTNAME":2,"DOMAIN":3,
                  "CMDLINE":4,"EXECUTABLE":5,"FILEPATH":6}
    iocs.sort(key=lambda x: (x[0], type_order.get(x[1],9), x[2]))

    # Per-type caps: ensure every IOC type is represented even when one type floods
    # IPs can be numerous (many logon sources); usernames and executables must not be lost
    _TYPE_CAPS = {
        "IP":         30,
        "USERNAME":   25,
        "HOSTNAME":   15,
        "DOMAIN":     10,
        "EXECUTABLE": 10,
        "CMDLINE":    10,
        "FILEPATH":    5,
    }
    type_counts: dict = {}
    final = []
    final_keys = set()
    for prio, t, v, c in iocs:
        k = f"{t}:{v.lower()}"
        if k in final_keys:
            continue
        cap = _TYPE_CAPS.get(t, 10)
        if type_counts.get(t, 0) >= cap:
            continue
        final_keys.add(k)
        final.append((t, v, c))
        type_counts[t] = type_counts.get(t, 0) + 1

    lines = ["=== §7 IOC CROSS-REFERENCE TABLE ===\n\n"]
    for ioc_type, value, context in final:
        lines.append(f"  {ioc_type:<12} {value:<45} ({context[:80]})\n")
    lines.append("\n")
    return "".join(lines)


def _section_instructions() -> str:
    """§8 — Analysis instructions for the LLM."""
    return (
        "=== §8 ANALYSIS INSTRUCTIONS ===\n\n"
        "Evidence hierarchy (use in this order):\n"
        "  1. §0 CROSS-SOURCE CORRELATIONS  — highest confidence, confirms pivots\n"
        "  2. §1 GLOBAL TIMELINE            — use for attack narrative order\n"
        "  3. §3 CRITICAL ALERTS            — individual rule detections\n"
        "  4. §5 CONFIRMED SUSPICIOUS EVENTS — supporting evidence\n"
        "  5. §4 WAF DETECTIONS             — web-tier initial access\n\n"
        "Signal interpretation:\n"
        "  DCSync Attack         → attacker extracted ALL AD password hashes\n"
        "  ntdsutil IFM          → AD database copied to disk for offline cracking\n"
        "  comsvcs.dll MiniDump  → LSASS memory dumped without Mimikatz.exe\n"
        "  AMSI Bypass           → PowerShell AV scanning was disabled before execution\n"
        "  Rclone / MEGAsync     → data staged and uploaded to cloud storage\n"
        "  DNS Tunneling/DGA     → C2 communication via DNS to evade firewall\n"
        "  Shadow Copy Deletion  → ransomware removing recovery points\n"
        "  wevtutil cl / EID 1102 → attacker destroying forensic evidence\n"
        "  WEB_TO_HOST pivot     → same IP in WAF + EVTX confirms attacker crossed tiers\n"
        "  Pass-the-Hash         → stolen NTLM hash used from a different machine\n"
        "  PSEXESVC.exe          → PsExec remote execution on this machine confirmed\n"
        "  wsmprovhost.exe       → WinRM remote session was active on this machine\n"
        "  Type 10 logon (EID 4624) → RDP interactive session — attacker had GUI access\n"
        "  ADRecon               → full Active Directory map was extracted\n"
        "  w.exe / wvspbind.exe  → custom remote tool deployed by attacker\n\n"
        "Rules:\n"
        "  - READ §B FIRST. Every §B confirmed behavior must appear in your narrative.\n"
        "  - §0 pivots are your strongest evidence of attack chain continuity.\n"
        "  - §1 timeline gives you the sequence — use exact timestamps.\n"
        "  - §7 EXECUTABLE entries = attacker tools confirmed running — name them.\n"
        "  - §7 USERNAME entries = actual account names — use them, not 'Account Unknown'.\n"
        "  - §7 USERNAME labelled 'SUSPECT' = account connected FROM a non-standard IP — "
        "treat as primary attacker candidate. Name it explicitly in the narrative.\n"
        "  - §7 USERNAME labelled 'Session user on compromised host' = legitimate user who "
        "logged in from a normal internal IP. They are VICTIMS (credentials at risk), NOT "
        "attackers. Do NOT list them as attackers. Do NOT include them in 'Affected Accounts' "
        "attacker list — only note they should have passwords reset as a precaution.\n"
        "  - Never invent IPs, usernames, or commands not present above.\n"
        "  - Remediation must name specific hosts and accounts from §7.\n"
        "  - Machine accounts (ending $) are never attackers.\n"
        "  - 127.0.0.1 as source = RDP tunneling, not a local user.\n\n"
    )


# ────────────────────────────────────────────────────────────────────────────
# MAIN BUILDER
# ────────────────────────────────────────────────────────────────────────────

def _section_process_chains(sigma_hits: list) -> str:
    """§PC — Parent→child process chains and attack time gaps from 4688/Sysmon-1 hits."""
    _SUBSTATUS = {
        "0xc000006a": "Wrong password",      "0xc0000064": "Account does not exist",
        "0xc000006d": "Bad username/auth",   "0xc000006e": "Account restrictions",
        "0xc000006f": "Outside logon hours", "0xc0000071": "Expired password",
        "0xc0000072": "Account disabled",    "0xc0000193": "Account expired",
        "0xc0000234": "Account locked out",  "0xc000015b": "Logon type not granted",
    }
    chains   = []
    gaps     = []
    seen_chains = set()

    for h in sigma_hits:
        raw  = h.get("sample_raw", "")
        if not raw:
            continue

        # Process chains from 4688 / Sysmon 1
        parent = ""
        child  = ""
        cmd    = ""
        m = re.search(r'"ParentProcessName"\s*:\s*"([^"]+)"', raw)
        if m: parent = m.group(1).split("\\")[-1]
        m = re.search(r'"NewProcessName"\s*:\s*"([^"]+)"', raw)
        if m: child = m.group(1).split("\\")[-1]
        if not child:
            m = re.search(r'"Image"\s*:\s*"([^"]+)"', raw)
            if m: child = m.group(1).split("\\")[-1]
        m = re.search(r'"CommandLine"\s*:\s*"((?:[^"\\]|\\.){5,})"', raw)
        if m:
            cmd = m.group(1).replace("\\r\\n","").replace("\\n"," ").replace('\\"','"')[:500]

        if parent and child:
            key = f"{parent}→{child}"
            if key not in seen_chains:
                seen_chains.add(key)
                entry = f"  {parent} → {child}"
                if cmd:
                    entry += f"\n    CMD: {cmd}"
                chains.append(entry)

        # Time gap for brute force / logon patterns
        first = h.get("first_seen", "")
        last  = h.get("last_seen",  "")
        rule  = h.get("rule_name",  "")
        count = h.get("count", 0)
        if first and last and first != last and count > 1:
            try:
                from datetime import datetime
                fmt = "%Y-%m-%dT%H:%M:%SZ"
                t1 = datetime.strptime(first[:19].replace(" ","T"), fmt)
                t2 = datetime.strptime(last[:19].replace(" ","T"),  fmt)
                secs = int((t2 - t1).total_seconds())
                if secs > 0:
                    dur = (f"{secs//3600}h {(secs%3600)//60}m"
                           if secs >= 3600 else f"{secs//60}m {secs%60}s")
                    rate = f"{count/max(secs/60,1):.1f} events/min"
                    gaps.append(f"  {rule}: {count} events over {dur}  ({rate})")
            except Exception:
                pass

    if not chains and not gaps:
        return ""

    lines = ["=== §PC PROCESS CHAINS & ATTACK TIMING ===\n\n"]
    if chains:
        lines.append("Process Execution Chains:\n")
        for c in chains[:10]:
            lines.append(c + "\n")
        lines.append("\n")
    if gaps:
        lines.append("Attack Duration & Rate:\n")
        for g in gaps[:10]:
            lines.append(g + "\n")
        lines.append("\n")
    return "".join(lines)


def build_correlated_context(
    templates:      list,
    sigma_hits:     list,
    past_incidents: list = None,
    pivots:         list = None,
    timeline:       list = None,
) -> str:
    # Build sigma EID lookup for §5 — keep highest-severity hit per EID
    # so the forensic block reflects the most suspicious match, not the last one parsed.
    sigma_by_eid = {}
    for h in sigma_hits:
        eid = _rule_to_eid(h.get("rule_name",""))
        if not eid:
            m = re.search(r'"EventID"\s*:\s*"?(\d+)"?', h.get("sample_raw",""))
            if m:
                eid = m.group(1)
        if eid:
            if eid not in sigma_by_eid:
                sigma_by_eid[eid] = h
            else:
                _ex_sev = SEVERITY_ORDER.index(sigma_by_eid[eid].get("severity","info")) \
                    if sigma_by_eid[eid].get("severity","info") in SEVERITY_ORDER else len(SEVERITY_ORDER)
                _new_sev = SEVERITY_ORDER.index(h.get("severity","info")) \
                    if h.get("severity","info") in SEVERITY_ORDER else len(SEVERITY_ORDER)
                if _new_sev < _ex_sev:
                    sigma_by_eid[eid] = h

    total_events = sum(t.get("count",0) for t in templates)
    total_groups = len(templates)

    # Build all sections
    sB  = _section_top_behaviors(sigma_hits, templates)
    s0  = _section_pivots(pivots or [])
    s1  = _section_timeline(timeline or [], pivots=pivots)
    s2  = _section_overview(sigma_hits, total_events, total_groups)
    s3  = _section_critical_alerts(sigma_hits)
    sPC = _section_process_chains(sigma_hits)
    s4  = _section_waf(templates)
    s5_s6, baseline_lines = _section_confirmed_events(templates, sigma_by_eid,
                                                       sigma_hits=sigma_hits)
    s7  = _section_ioc_table(sigma_hits, templates, pivots=pivots)
    s8  = _section_instructions()

    # §B, §PC, §0–§3, §7–§8 are never truncated
    # §B goes first so the LLM reads grounded behaviors before raw alerts
    NEVER_TRUNCATE = sB + sPC + s0 + s1 + s2 + s3 + s7 + s8
    CAN_TRUNCATE   = s4 + s5_s6

    context = NEVER_TRUNCATE + CAN_TRUNCATE

    # Budget: only drop baseline (§9) and then CAN_TRUNCATE tail if needed
    MAX_CHARS = 200_000  # aligned with TWO_PASS_THRESHOLD raise
    if len(context) > MAX_CHARS:
        context = NEVER_TRUNCATE + CAN_TRUNCATE[:MAX_CHARS - len(NEVER_TRUNCATE)]
        context += "\n  [Some event details trimmed — critical alerts preserved]\n"

    # Append baseline at end if room
    if len(context) < MAX_CHARS - 500 and baseline_lines:
        context += "=== §9 BASELINE NORMAL ACTIVITY ===\n"
        context += "".join(baseline_lines[:5])
        context += "\n"

    return context


def run_triage(
    templates_path:  str = "uploads/templates.json",
    sigma_path:      str = "uploads/sigma_hits.json",
    output_path:     str = "uploads/triage_context.txt",
    corr_path:       str = None,
    timeline_path:   str = None,
    past_incidents:  list = None,
) -> str:
    # Load templates
    try:
        with open(templates_path) as f:
            templates = json.load(f)
    except FileNotFoundError:
        print(f"[triage] templates not found: {templates_path}")
        templates = []

    # Merge all sigma sources — deduplicate by rule_name+source
    sigma_hits_raw = []
    for path in [sigma_path, "uploads/scenario_hits.json",
                 "uploads/sigma_lite_hits.json"]:
        if os.path.exists(path):
            with open(path) as f:
                hits = json.load(f)
            sigma_hits_raw.extend(hits)
            print(f"[triage] Loaded {len(hits)} hits from {path}")

    # Deduplicate: same rule_name + source → keep highest confidence copy
    seen_rules: dict = {}
    for h in sigma_hits_raw:
        key = f"{h.get('rule_name','')}|{h.get('source','')}"
        if key not in seen_rules:
            seen_rules[key] = h
        elif h.get("confidence", 0) > seen_rules[key].get("confidence", 0):
            seen_rules[key] = h
    sigma_hits = list(seen_rules.values())
    print(f"[triage] After dedup: {len(sigma_hits)} unique hits")

    # Load cross-source correlation outputs
    pivots   = []
    timeline = []
    _corr_file     = corr_path or "uploads/correlation_hits.json"
    _timeline_file = timeline_path or "uploads/global_timeline.json"
    if os.path.exists(_corr_file):
        with open(_corr_file) as f:
            pivots = json.load(f)
        print(f"[triage] Loaded {len(pivots)} correlation pivots")
        # Cap pivots to avoid bloating the triage context.
        # Keep all high-value pivot types; limit LATERAL_CHAIN (can be hundreds).
        _PIVOT_CAPS = {"WEB_TO_HOST": 30, "CRED_REUSE": 20,
                       "LATERAL_CHAIN": 20, "HOST_TO_DNS": 15, "C2_BEACON": 15}
        _by_type: dict = {}
        for pv in pivots:
            pt = pv.get("pivot_type", "OTHER")
            _by_type.setdefault(pt, []).append(pv)
        pivots = []
        for pt, cap in _PIVOT_CAPS.items():
            pivots.extend(_by_type.get(pt, [])[:cap])
        # Preserve original sort order (WEB_TO_HOST → CRED_REUSE → LATERAL_CHAIN)
        print(f"[triage] After capping: {len(pivots)} pivots")
    if os.path.exists(_timeline_file):
        with open(_timeline_file) as f:
            timeline = json.load(f)
        print(f"[triage] Loaded {len(timeline)} timeline entries")

    context = build_correlated_context(
        templates, sigma_hits, past_incidents,
        pivots=pivots, timeline=timeline
    )

    os.makedirs(
        os.path.dirname(output_path) if os.path.dirname(output_path) else ".",
        exist_ok=True
    )
    with open(output_path, "w") as f:
        f.write(context)

    print(f"[triage] {len(context):,} chars built → {output_path}")
    return context


if __name__ == "__main__":
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    context = run_triage()
    print("\n" + "=" * 60)
    print(context[:4000])
    if len(context) > 4000:
        print(f"\n... [{len(context)-4000:,} more chars] ...")
