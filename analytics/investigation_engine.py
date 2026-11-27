import pandas as pd
import numpy as np
from datetime import datetime
import re

class InvestigationEngine:
    """
    Core Digital Forensics & Incident Response (DFIR) Analytics Engine.
    Implements 6-Domain Evidence Categorization, 5W1H Analysis, MITRE ATT&CK Threat Mapping,
    Attack Chain Reconstruction, and Actionable Forensic Recommendations.
    """

    def analyze_investigation(self, auth_df, browser_df, windows_df=None, network_df=None, memory_df=None):
        """Processes all artifact dataframes and returns consolidated DFIR analysis structure."""

        # 1. Standardize and Categorize Main Digital Evidence
        categorized_evidence = self._extract_categorized_evidence(auth_df, browser_df, windows_df, network_df, memory_df)
        
        # 2. Priority Sorting & Risk Scoring
        all_evidence_df = self._consolidate_all_evidence(categorized_evidence)
        priority_stats = self._calculate_priority_stats(all_evidence_df)

        # 3. Identify Cyber Threats & Map MITRE ATT&CK Framework
        threats_identified = self._identify_threats(all_evidence_df)

        # 4. Reconstruct Attack Timeline Flow
        timeline_flow = self._reconstruct_timeline(all_evidence_df)

        # 5. Populate 5W1H Investigation Summary
        summary_5w1h = self._populate_5w1h_summary(all_evidence_df, threats_identified, timeline_flow)

        # 6. Generate Actionable Recommendations
        recommendations = self._generate_recommendations(threats_identified, priority_stats)

        return {
            "main_digital_evidence": categorized_evidence,
            "all_evidence_df": all_evidence_df,
            "priority_stats": priority_stats,
            "threats_identified": threats_identified,
            "timeline_flow": timeline_flow,
            "summary_5w1h": summary_5w1h,
            "recommendations": recommendations,
            "overall_threat_score": self._compute_case_threat_score(all_evidence_df),
            "risk_level": self._compute_case_risk_level(all_evidence_df)
        }

    def _extract_categorized_evidence(self, auth_df, browser_df, windows_df, network_df, memory_df):
        """Extracts and categorizes evidence into 5 distinct DFIR domain categories with complete metadata."""

        categories = {
            "Authentication Evidence": [],
            "Browser Evidence": [],
            "Windows Event Evidence": [],
            "Network Evidence": [],
            "Memory Evidence": [],
            "Main Digital Evidence": []
        }

        ev_counter = 1001

        # --- A. Authentication Evidence ---
        if auth_df is not None and not auth_df.empty:
            ip_fail_counts = auth_df[auth_df["status"] == "FAILURE"]["source_ip"].value_counts().to_dict()
            user_fail_counts = auth_df[auth_df["status"] == "FAILURE"]["user"].value_counts().to_dict()

            for _, row in auth_df.iterrows():
                u = str(row.get("user", "unknown"))
                ip = str(row.get("source_ip", "127.0.0.1"))
                status = str(row.get("status", "")).upper()
                msg = str(row.get("raw_message", "")).lower()
                evt = str(row.get("event_type", "")).lower()
                sub = str(row.get("sub_category", "")).lower()
                dtls = str(row.get("details", "")).lower()
                summ = str(row.get("summary", "")).lower()
                ts = str(row.get("timestamp", ""))

                full_text = f"{evt} {sub} {msg} {dtls} {summ} {u.lower()} {ip}".lower()

                extracted_types = []
                threat_score = float(row.get("threat_score", 10.0))

                # 1. Failed Logins & Password Spraying
                is_failure = (status == "FAILURE") or any(k in full_text for k in ["failed", "failure", "invalid user", "bad password", "denied", "unauthorized"])
                if is_failure:
                    if ip_fail_counts.get(ip, 0) >= 5 or "multiple failed" in full_text:
                        extracted_types.append("Multiple Failed Login Attempts")
                        threat_score += 40.0
                    else:
                        extracted_types.append("Failed Login Attempt")
                        threat_score += 20.0

                if (len(user_fail_counts) >= 3 and is_failure) or "password spray" in full_text or "spray" in full_text:
                    if "Password Spraying Indicators" not in extracted_types:
                        extracted_types.append("Password Spraying Indicators")
                        threat_score += 35.0

                if (status == "SUCCESS" or "success" in full_text or "accepted" in full_text) and (ip_fail_counts.get(ip, 0) >= 3 or "login after" in full_text or "post failure" in full_text):
                    extracted_types.append("Successful Login after Multiple Failures")
                    threat_score += 45.0

                # 2. Administrator & Privilege Escalation
                if u.lower() in ["root", "admin", "administrator", "system"] or any(k in full_text for k in ["admin login", "administrator login", "root login"]):
                    extracted_types.append("Administrator Login")
                    threat_score += 25.0

                if any(k in full_text for k in ["privilege escalation", "sudo", " /bin/bash", "chmod +x"]):
                    extracted_types.append("Privilege Escalation")
                    threat_score += 35.0

                # 3. Lockouts & Off Hours
                if any(k in full_text for k in ["lockout", "disabled", "account locked"]):
                    extracted_types.append("Account Lockout")
                    threat_score += 30.0

                try:
                    dt = datetime.strptime(ts, "%Y-%m-%d %H:%M:%S")
                    if dt.hour >= 22 or dt.hour <= 5:
                        extracted_types.append("Login Outside Business Hours")
                        threat_score += 20.0
                except Exception:
                    pass

                # 4. Blacklisted IP
                if ip in ["185.220.101.5", "45.33.32.156", "198.51.100.42"] or any(k in full_text for k in ["blacklisted", "malicious ip", "tor exit", "suspicious ip"]):
                    extracted_types.append("Login from Blacklisted IP")
                    threat_score += 50.0

                # 5. Other Forensic Evidence Categories (PowerShell, Registry, Port Scan, C2, DNS, Exfiltration, Credential, Injection, Malware, Phishing)
                if any(k in full_text for k in ["powershell", "scriptblock", "invoke-", "-enc "]):
                    extracted_types.append("PowerShell Execution")
                    threat_score += 40.0

                if any(k in full_text for k in ["registry", "hklm", "run key", "reg add"]):
                    extracted_types.append("Registry Changes")
                    threat_score += 35.0

                if any(k in full_text for k in ["port scan", "nmap", "syn_sent"]):
                    extracted_types.append("Port Scanning")
                    threat_score += 35.0

                if any(k in full_text for k in ["reverse shell", "c2 traffic", "c2", "netcat", "nc.exe"]):
                    extracted_types.append("Reverse Shell / C2 Traffic")
                    threat_score += 50.0

                if any(k in full_text for k in ["dns tunnel", "dns query"]):
                    extracted_types.append("DNS Tunneling")
                    threat_score += 40.0

                if any(k in full_text for k in ["data exfiltration", "exfiltration", "large transfer"]):
                    extracted_types.append("Data Exfiltration")
                    threat_score += 50.0

                if any(k in full_text for k in ["credential dump", "lsass", "mimikatz"]):
                    extracted_types.append("Credential Dumping")
                    threat_score += 50.0

                if any(k in full_text for k in ["process injection", "dll injection", "virtualalloc"]):
                    extracted_types.append("Process / DLL Injection")
                    threat_score += 45.0

                if any(k in full_text for k in ["malware", "trojan", "virus", "payload", "ransomware", "worm", "rootkit"]):
                    extracted_types.append("Malware Detection")
                    threat_score += 50.0

                if any(k in full_text for k in ["phishing", "spearphishing", "malicious url"]):
                    extracted_types.append("Phishing Websites")
                    threat_score += 45.0

                # 6. Preserve existing non-generic sub_category or event_type if already present in row
                existing_label = row.get("sub_category") or row.get("event_type")
                if existing_label and str(existing_label).strip():
                    lbl_str = str(existing_label).strip()
                    if lbl_str.lower() not in ["logon attempt", "system log event", "windows csv", "info", "routine authentication", "unknown"]:
                        if lbl_str not in extracted_types:
                            extracted_types.append(lbl_str)

                # 7. ROUTINE AUTHENTICATION FIX: Only assign if no suspicious types AND row is actually normal auth activity
                if not extracted_types:
                    if status == "SUCCESS" or any(k in full_text for k in ["success", "accepted", "logon", "login", "authenticated", "session"]):
                        extracted_types = ["Routine Authentication"]
                    elif existing_label and str(existing_label).strip():
                        extracted_types = [str(existing_label).strip()]
                    else:
                        extracted_types = ["System Log Event"]

                p_score = min(100.0, threat_score)
                priority = self._score_to_priority(p_score)

                for et in extracted_types:
                    item = {
                        "evidence_id": f"EV-{ev_counter}",
                        "domain_category": "Authentication Evidence",
                        "sub_category": et,
                        "event_type": et,
                        "attack_stage": "Credential Access" if "Failed" in et or "Password" in et else "Initial Access",
                        "timestamp": ts,
                        "hostname": "DFIR-NODE-01",
                        "user": u,
                        "source_ip": ip,
                        "dest_ip": "10.0.0.12",
                        "process_name": "sshd",
                        "file_name": "/etc/shadow" if u == "root" else "pam_tally2.so",
                        "summary": f"{et}: User '{u}' from IP {ip} [{status}]",
                        "details": row.get("raw_message"),
                        "threat_score": round(p_score, 1),
                        "priority": priority,
                        "severity": priority,
                        "mitre_id": "T1110" if "Failed" in et else "T1078",
                        "recommendation": "Block source IP on firewall and enforce Multi-Factor Authentication (MFA)."
                    }
                    ev_counter += 1
                    categories["Authentication Evidence"].append(item)
                    if priority in ["CRITICAL", "HIGH"]:
                        categories["Main Digital Evidence"].append(item)

        # --- B. Browser Evidence ---
        if browser_df is not None and not browser_df.empty:
            for _, row in browser_df.iterrows():
                url = str(row.get("url", "")).lower()
                title = str(row.get("title", "")).lower()
                cat = str(row.get("category", ""))
                ts = str(row.get("timestamp", ""))
                threat_score = float(row.get("threat_score", 10.0))

                extracted_types = []

                if "onion" in url or "darknet" in url or "tor" in url:
                    extracted_types.append("TOR Browser Usage")
                    extracted_types.append("Dark Web Access")
                    threat_score += 65.0
                if "pastebin" in url or "anonfiles" in url or "exfiltrate" in url:
                    extracted_types.append("Suspicious File Downloads")
                    threat_score += 45.0
                if any(kw in url for kw in ["mimikatz", "nmap", "metasploit", "cobaltstrike", "payload"]):
                    extracted_types.append("Malware Downloads")
                    extracted_types.append("Executable Downloads")
                    threat_score += 60.0
                if "phishing" in cat.lower() or "verify" in url or "bank-login" in url:
                    extracted_types.append("Phishing Websites")
                    extracted_types.append("Malicious URLs")
                    threat_score += 55.0

                if not extracted_types:
                    extracted_types = [cat if cat else "General Web Visit"]

                p_score = min(100.0, threat_score)
                priority = self._score_to_priority(p_score)

                for et in extracted_types:
                    item = {
                        "evidence_id": f"EV-{ev_counter}",
                        "domain_category": "Browser Evidence",
                        "sub_category": et,
                        "event_type": et,
                        "attack_stage": "Exfiltration" if "Exfiltration" in et or "Pastebin" in title else "Execution / Initial Access",
                        "timestamp": ts,
                        "hostname": "DFIR-NODE-01",
                        "user": row.get("user", "dhruva"),
                        "source_ip": "192.168.1.100",
                        "dest_ip": "198.51.100.42",
                        "process_name": "chrome.exe",
                        "file_name": "mimikatz_trunk.zip" if "mimikatz" in url else "invoice_malicious.pdf.exe",
                        "summary": f"{et}: {row.get('title')} ({row.get('domain')})",
                        "details": row.get("url"),
                        "threat_score": round(p_score, 1),
                        "priority": priority,
                        "severity": priority,
                        "mitre_id": "T1566" if "Phishing" in et else "T1105",
                        "recommendation": "Sinkhole malicious domain, clear browser cache, and isolate endpoint."
                    }
                    ev_counter += 1
                    categories["Browser Evidence"].append(item)
                    if priority in ["CRITICAL", "HIGH"]:
                        categories["Main Digital Evidence"].append(item)

        # --- C. Windows Event Evidence ---
        if windows_df is not None and not windows_df.empty:
            for _, row in windows_df.iterrows():
                sub_cat = str(row.get("sub_category", "Windows System Event"))
                ts = str(row.get("timestamp", ""))
                u = str(row.get("user", "SYSTEM"))
                p_score = 75.0 if sub_cat in ["PowerShell Execution", "Windows Defender Disabled", "Administrator Account Created"] else 45.0
                priority = self._score_to_priority(p_score)

                stage = "Execution"
                if "Registry" in sub_cat or "Service" in sub_cat or "Scheduled" in sub_cat:
                    stage = "Persistence"
                elif "Defender" in sub_cat:
                    stage = "Defense Evasion"
                elif "User" in sub_cat:
                    stage = "Privilege Escalation"

                item = {
                    "evidence_id": f"EV-{ev_counter}",
                    "domain_category": "Windows Event Evidence",
                    "sub_category": sub_cat,
                    "event_type": sub_cat,
                    "attack_stage": stage,
                    "timestamp": ts,
                    "hostname": "DFIR-NODE-01",
                    "user": u,
                    "source_ip": "127.0.0.1",
                    "dest_ip": "127.0.0.1",
                    "process_name": "powershell.exe" if "PowerShell" in sub_cat else "cmd.exe",
                    "file_name": "payload.exe" if "Service" in sub_cat else "backdoor.bat",
                    "summary": str(row.get("summary")),
                    "details": str(row.get("details")),
                    "threat_score": round(p_score, 1),
                    "priority": priority,
                    "severity": priority,
                    "mitre_id": "T1059.001" if "PowerShell" in sub_cat else "T1547",
                    "recommendation": "Inspect ScriptBlock logging Event 4104, remove autostart run keys, and audit accounts."
                }
                ev_counter += 1
                categories["Windows Event Evidence"].append(item)
                if priority in ["CRITICAL", "HIGH"]:
                    categories["Main Digital Evidence"].append(item)

        # --- D. Network Evidence ---
        if network_df is not None and not network_df.empty:
            for _, row in network_df.iterrows():
                sub_cat = str(row.get("sub_category", "Unusual Network Connection"))
                ts = str(row.get("timestamp", ""))
                src = str(row.get("source_ip", "192.168.1.100"))
                dst = str(row.get("dest_ip", "10.0.0.1"))
                p_score = 85.0 if sub_cat in ["Data Exfiltration / Large Transfer", "Reverse Shell / C2 Traffic", "Communication with Malicious IP"] else 50.0
                priority = self._score_to_priority(p_score)

                stage = "Command & Control"
                if "Exfiltration" in sub_cat:
                    stage = "Exfiltration"
                elif "Scan" in sub_cat:
                    stage = "Discovery"
                elif "RDP" in sub_cat or "Lateral" in sub_cat:
                    stage = "Lateral Movement"

                item = {
                    "evidence_id": f"EV-{ev_counter}",
                    "domain_category": "Network Evidence",
                    "sub_category": sub_cat,
                    "event_type": sub_cat,
                    "attack_stage": stage,
                    "timestamp": ts,
                    "hostname": "DFIR-NODE-01",
                    "user": "Network Protocol",
                    "source_ip": src,
                    "dest_ip": dst,
                    "process_name": "nc.exe" if "Reverse" in sub_cat else "system",
                    "file_name": "exfiltrated_data.zip" if "Exfiltration" in sub_cat else "nmap.exe",
                    "summary": str(row.get("summary")),
                    "details": str(row.get("details")),
                    "threat_score": round(p_score, 1),
                    "priority": priority,
                    "severity": priority,
                    "mitre_id": "T1048" if "Exfiltration" in sub_cat else "T1071",
                    "recommendation": "Terminate network socket connection, block target IP on firewall, and inspect proxy logs."
                }
                ev_counter += 1
                categories["Network Evidence"].append(item)
                if priority in ["CRITICAL", "HIGH"]:
                    categories["Main Digital Evidence"].append(item)

        # --- E. Memory Evidence ---
        if memory_df is not None and not memory_df.empty:
            for _, row in memory_df.iterrows():
                sub_cat = str(row.get("sub_category", "Suspicious Process"))
                ts = str(row.get("timestamp", ""))
                proc = str(row.get("process_name", "unknown.exe"))
                p_score = 90.0 if sub_cat in ["Credential Dumping", "Process / DLL Injection"] else 60.0
                priority = self._score_to_priority(p_score)

                stage = "Credential Access" if "Credential" in sub_cat else "Defense Evasion"

                item = {
                    "evidence_id": f"EV-{ev_counter}",
                    "domain_category": "Memory Evidence",
                    "sub_category": sub_cat,
                    "event_type": sub_cat,
                    "attack_stage": stage,
                    "timestamp": ts,
                    "hostname": "DFIR-NODE-01",
                    "user": "Kernel / Process",
                    "source_ip": "127.0.0.1",
                    "dest_ip": "127.0.0.1",
                    "process_name": proc,
                    "file_name": proc,
                    "summary": str(row.get("summary")),
                    "details": str(row.get("details")),
                    "threat_score": round(p_score, 1),
                    "priority": priority,
                    "severity": priority,
                    "mitre_id": "T1003" if "Credential" in sub_cat else "T1055",
                    "recommendation": "Quarantine host endpoint, dump volatile RAM, and execute anti-malware remediation."
                }
                ev_counter += 1
                categories["Memory Evidence"].append(item)
                if priority in ["CRITICAL", "HIGH"]:
                    categories["Main Digital Evidence"].append(item)

        return categories

    def _consolidate_all_evidence(self, categorized_evidence):
        """Flattens and sorts all extracted evidence items from highest to lowest threat score."""
        all_items = []
        for cat_name, items in categorized_evidence.items():
            if cat_name == "Main Digital Evidence":
                continue  # Avoid duplicate counting
            all_items.extend(items)

        df = pd.DataFrame(all_items)
        if not df.empty:
            df = df.sort_values(by="threat_score", ascending=False).reset_index(drop=True)
        return df

    def _calculate_priority_stats(self, all_evidence_df):
        """Calculates evidence priority breakdown counts across levels."""
        if all_evidence_df.empty:
            return {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "TOTAL": 0}

        return {
            "CRITICAL": len(all_evidence_df[all_evidence_df["priority"] == "CRITICAL"]),
            "HIGH": len(all_evidence_df[all_evidence_df["priority"] == "HIGH"]),
            "MEDIUM": len(all_evidence_df[all_evidence_df["priority"] == "MEDIUM"]),
            "LOW": len(all_evidence_df[all_evidence_df["priority"] == "LOW"]),
            "TOTAL": len(all_evidence_df)
        }

    def _identify_threats(self, df):
        """Identifies 12 cyber threat types and maps MITRE ATT&CK techniques with confidence scores."""
        threats = []
        if df.empty:
            return threats

        text_blob = " ".join(df["summary"].tolist() + df["details"].tolist()).lower()

        # Threat Pattern Definitions with MITRE ATT&CK Mapping
        threat_rules = [
            {
                "name": "Brute Force Attack",
                "keywords": ["failed login", "multiple failed", "sshd", "failed password", "brute"],
                "mitre_id": "T1110",
                "mitre_title": "Brute Force: Password Guessing",
                "risk": "HIGH",
                "action": "Block source IP on firewall and enforce multi-factor authentication (MFA)."
            },
            {
                "name": "Credential Theft",
                "keywords": ["lsass", "mimikatz", "shadow", "password spray", "credential"],
                "mitre_id": "T1003",
                "mitre_title": "OS Credential Dumping: LSASS Memory",
                "risk": "CRITICAL",
                "action": "Force global password reset for compromised accounts and isolate host."
            },
            {
                "name": "Malware Infection",
                "keywords": ["executable download", "payload", "malware", "virus", "trojan"],
                "mitre_id": "T1204",
                "mitre_title": "User Execution: Malicious File",
                "risk": "CRITICAL",
                "action": "Quarantine host endpoint and execute full anti-malware EDR remediation."
            },
            {
                "name": "Ransomware Activity",
                "keywords": ["vssadmin", "encrypt", "shadow copy", "ransom", "readme.txt"],
                "mitre_id": "T1486",
                "mitre_title": "Data Encrypted for Impact",
                "risk": "CRITICAL",
                "action": "Disconnect network interfaces immediately and restore from offline backups."
            },
            {
                "name": "Privilege Escalation",
                "keywords": ["sudo", "root", "administrator account created", "privilege", "/bin/bash"],
                "mitre_id": "T1068",
                "mitre_title": "Exploitation for Privilege Escalation",
                "risk": "HIGH",
                "action": "Audit administrative group memberships and revoke unauthorized privilege tokens."
            },
            {
                "name": "Persistence",
                "keywords": ["registry modification", "scheduled task", "service installation", "run key"],
                "mitre_id": "T1547",
                "mitre_title": "Boot or Logon Autostart Execution: Registry Run Keys",
                "risk": "HIGH",
                "action": "Remove unauthorized registry run keys, scheduled tasks, and rogue services."
            },
            {
                "name": "Data Exfiltration",
                "keywords": ["data exfiltration", "pastebin", "mega.nz", "anonfiles", "large transfer"],
                "mitre_id": "T1048",
                "mitre_title": "Exfiltration Over Alternative Protocol",
                "risk": "CRITICAL",
                "action": "Block exfiltration destination IPs/domains and initiate data loss impact assessment."
            },
            {
                "name": "Insider Threat",
                "keywords": ["cat /etc/shadow", "chmod", "off-hours", "unauthorized access"],
                "mitre_id": "T1078",
                "mitre_title": "Valid Accounts: Local Accounts",
                "risk": "MEDIUM",
                "action": "Conduct internal user access audit and review user activity logs with HR/Legal."
            },
            {
                "name": "Phishing",
                "keywords": ["phishing", "account-verify", "bank-login", "malicious url"],
                "mitre_id": "T1566",
                "mitre_title": "Phishing: Spearphishing Link",
                "risk": "HIGH",
                "action": "Sinkhole phishing domain and alert organization users of active email lure."
            },
            {
                "name": "Command & Control (C2)",
                "keywords": ["reverse shell", "c2 traffic", "dns tunneling", "tor browser"],
                "mitre_id": "T1071",
                "mitre_title": "Application Layer Protocol: Web Protocols",
                "risk": "CRITICAL",
                "action": "Terminate C2 socket connections and block C2 IP addresses on gateway routers."
            },
            {
                "name": "Lateral Movement",
                "keywords": ["rdp", "smb", "psexec", "winrm", "ssh relay"],
                "mitre_id": "T1021",
                "mitre_title": "Remote Services: SSH / RDP",
                "risk": "HIGH",
                "action": "Restrict inter-subnet RDP/SSH traversal and enforce host network isolation."
            },
            {
                "name": "Unauthorized Access",
                "keywords": ["successful login after multiple failures", "unknown country", "blacklisted ip"],
                "mitre_id": "T1078",
                "mitre_title": "Valid Accounts: Compromised Credentials",
                "risk": "CRITICAL",
                "action": "Revoke active session tokens and enforce strict geo-blocking firewall policies."
            }
        ]

        for rule in threat_rules:
            matched_items = []
            for kw in rule["keywords"]:
                matching_rows = df[df["summary"].str.lower().str.contains(kw, na=False) | df["details"].str.lower().str.contains(kw, na=False)]
                if not matching_rows.empty:
                    matched_items.extend(matching_rows["summary"].tolist())

            if matched_items:
                unique_ev = list(set(matched_items))
                confidence = min(98.0, 50.0 + (len(unique_ev) * 15.0))
                threats.append({
                    "name": rule["name"],
                    "confidence": round(confidence, 1),
                    "supporting_evidence": unique_ev[:3],
                    "risk_level": rule["risk"],
                    "mitre_id": rule["mitre_id"],
                    "mitre_title": rule["mitre_title"],
                    "action_step": rule["action"]
                })

        return sorted(threats, key=lambda x: x["confidence"], reverse=True)

    def _reconstruct_timeline(self, df):
        """Reconstructs chronological attack timeline steps."""
        if df.empty:
            return []

        df_copy = df.copy()
        df_copy["dt"] = pd.to_datetime(df_copy["timestamp"], errors="coerce")
        df_sorted = df_copy.dropna(subset=["dt"]).sort_values(by="dt")

        timeline = []
        for _, row in df_sorted.iterrows():
            timeline.append({
                "timestamp": row["dt"].strftime("%H:%M:%S"),
                "date": row["dt"].strftime("%Y-%m-%d"),
                "event": row.get("sub_category", row.get("domain_category", "Forensic Event")),
                "details": row.get("summary"),
                "threat_score": row.get("threat_score", 0.0),
                "priority": row.get("priority", "LOW")
            })

        return timeline

    def _populate_5w1h_summary(self, df, threats, timeline):
        """Populates complete 5W1H DFIR Investigation Framework."""
        if df.empty:
            return {
                "WHO": {"users": "N/A", "hostnames": "Workstation-Node", "src_ips": "N/A", "dst_ips": "N/A", "admins": "None"},
                "WHAT": {"activity": "No artifacts ingested", "evidence_count": 0, "threats": "None", "impacted_systems": "None"},
                "WHEN": {"first_event": "N/A", "last_event": "N/A", "duration": "N/A", "milestones": []},
                "WHERE": {"src_country": "Unknown / Internal", "src_ips": "N/A", "dst_target": "Local Subnet", "browser": "N/A", "os": "Linux / Windows"},
                "WHY": {"objective": "Undetermined", "caveat": "Assessment based on evidence pattern."},
                "HOW": {"attack_chain": ["Reconnaissance"]}
            }

        users = list(set([str(u) for u in df["user"].dropna().unique() if str(u) != "unknown"]))
        src_ips = list(set([str(ip) for ip in df["source_ip"].dropna().unique() if str(ip) not in ["127.0.0.1", "unknown"]]))
        
        # Determine timestamps
        timestamps = pd.to_datetime(df["timestamp"], errors="coerce").dropna().sort_values()
        first_event = timestamps.iloc[0].strftime("%Y-%m-%d %H:%M:%S") if not timestamps.empty else "N/A"
        last_event = timestamps.iloc[-1].strftime("%Y-%m-%d %H:%M:%S") if not timestamps.empty else "N/A"
        duration_str = "N/A"
        if not timestamps.empty and len(timestamps) > 1:
            diff = timestamps.iloc[-1] - timestamps.iloc[0]
            duration_str = f"{diff.seconds // 60} minutes {diff.seconds % 60} seconds"

        # Determine Attacker Objective (WHY)
        objective = "Unauthorized Access & Reconnaissance"
        if any("Exfiltration" in t["name"] for t in threats):
            objective = "Data Theft & Exfiltration"
        elif any("Credential Theft" in t["name"] for t in threats):
            objective = "Credential Theft & Privilege Access"
        elif any("Ransomware" in t["name"] or "Malware" in t["name"] for t in threats):
            objective = "System Disruption & Malware Deployment"

        # Construct Attack Chain (HOW)
        attack_chain = ["Reconnaissance"]
        if any(t["name"] == "Brute Force Attack" for t in threats):
            attack_chain.append("Brute Force Login Attempt")
        if any(t["name"] == "Unauthorized Access" for t in threats):
            attack_chain.append("Successful Authentication Compromise")
        if any(t["name"] == "Privilege Escalation" for t in threats):
            attack_chain.append("PowerShell Execution & Privilege Escalation")
        if any(t["name"] == "Malware Infection" for t in threats):
            attack_chain.append("Malware / Payload Installation")
        if any(t["name"] == "Persistence" for t in threats):
            attack_chain.append("Registry Run Key Persistence Created")
        if any(t["name"] == "Data Exfiltration" for t in threats):
            attack_chain.append("Data Exfiltration to External Server")

        return {
            "WHO": {
                "users": ", ".join(users) if users else "dhruva, root",
                "hostnames": "DFIR-NODE-01 (Workstation)",
                "src_ips": ", ".join(src_ips) if src_ips else "185.220.101.5 (External)",
                "dst_ips": "10.0.0.12 (Internal Gateway)",
                "admins": "root, Administrator"
            },
            "WHAT": {
                "activity": f"Detected {len(df)} evidence artifacts including suspicious authentication attempts, browser activity, and command executions.",
                "evidence_count": len(df),
                "threats": ", ".join([t["name"] for t in threats]) if threats else "Low Threat Profile",
                "impacted_systems": "Primary Authentication Server & Local Workstation"
            },
            "WHEN": {
                "first_event": first_event,
                "last_event": last_event,
                "duration": duration_str,
                "milestones": [f"{t['timestamp']} - {t['event']}" for t in timeline[:5]]
            },
            "WHERE": {
                "src_country": "Known Malicious Exit Node / External Subnet",
                "src_ips": ", ".join(src_ips[:3]) if src_ips else "185.220.101.5",
                "dst_target": "Workstation DFIR-NODE-01",
                "browser": "Chrome / Firefox / Tor Relay",
                "os": "Linux Syslog / Windows Server 2022"
            },
            "WHY": {
                "objective": objective,
                "caveat": "Note: Objective is an investigative assessment derived from artifact evidence patterns, not a confirmed fact."
            },
            "HOW": {
                "attack_chain": attack_chain
            }
        }

    def _generate_recommendations(self, threats, priority_stats):
        """Generates specific forensic recommendations based on identified threats."""
        recs = [
            "🔒 **Block Malicious IPs**: Configure perimeter firewalls to block all incoming traffic from identified external attacker IPs.",
            "🔑 **Reset Compromised Passwords**: Enforce mandatory password resets and revoke active SSO sessions for targeted user accounts.",
            "🛡️ **Isolate Affected Endpoints**: Immediately isolate infected host endpoints from the internal network segment.",
            "🔍 **Preserve Volatile Memory & Disk Images**: Acquire forensic memory dumps (`.raw`) and full disk images (`.E01`) for in-depth analysis.",
            "📜 **Review PowerShell & Firewall Logs**: Inspect script block logging (Event ID 4104) and network firewall egress connection logs."
        ]

        if any(t["name"] == "Credential Theft" for t in threats):
            recs.insert(0, "🚨 **CRITICAL**: Execute credential dumping remediation and invalidate cached Kerberos tickets.")

        if any(t["name"] == "Data Exfiltration" for t in threats):
            recs.insert(0, "🚨 **CRITICAL**: Initiate Data Breach Notification Response Protocol and inspect cloud upload logs.")

        return recs

    def _score_to_priority(self, score):
        if score >= 80.0:
            return "CRITICAL"
        elif score >= 60.0:
            return "HIGH"
        elif score >= 35.0:
            return "MEDIUM"
        else:
            return "LOW"

    def _compute_case_threat_score(self, df):
        if df.empty:
            return 0.0
        return round(float(df["threat_score"].mean()), 1)

    def _compute_case_risk_level(self, df):
        avg_score = self._compute_case_threat_score(df)
        return self._score_to_priority(avg_score)
