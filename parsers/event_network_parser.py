import io
import re
import pandas as pd
from datetime import datetime

class EventNetworkParser:
    """Parses Windows Event logs, Network activity logs, and Memory forensic exports."""

    def parse_windows_events(self, file_content_str):
        """Parses Windows Event Log CSV exports (PowerShell, Registry, User Creation, Defender, Services)."""
        try:
            df_raw = pd.read_csv(io.StringIO(file_content_str))
        except Exception:
            return pd.DataFrame()

        records = []
        cols = {c.lower(): c for c in df_raw.columns}

        for _, row in df_raw.iterrows():
            ts = str(row.get(cols.get("timestamp", "Timestamp"), row.get(cols.get("date", "Date"), datetime.now().strftime("%Y-%m-%d %H:%M:%S"))))
            event_id = str(row.get(cols.get("event_id", "Event_ID"), row.get(cols.get("eventid", "EventID"), "1000")))
            task = str(row.get(cols.get("task", "Task"), row.get(cols.get("description", "Description"), "Windows Event")))
            details = str(row.get(cols.get("details", "Details"), str(row.to_dict())))
            user = str(row.get(cols.get("user", "User"), "SYSTEM"))

            # Categorize Windows Event Indicators
            category = "Windows System Event"
            details_lower = details.lower()
            
            if "powershell" in details_lower or event_id == "4104" or "invoke-" in details_lower or "-enc" in details_lower:
                category = "PowerShell Execution"
            elif "registry" in details_lower or event_id == "4657" or "hklm" in details_lower or "run" in details_lower:
                category = "Registry Modification"
            elif "4720" in event_id or "new user" in details_lower or "account created" in details_lower:
                category = "New User Created"
            elif "4728" in event_id or "admin" in details_lower and "group" in details_lower:
                category = "Administrator Account Created"
            elif "5001" in event_id or "defender" in details_lower and "disable" in details_lower:
                category = "Windows Defender Disabled"
            elif "7045" in event_id or "service" in details_lower and "installed" in details_lower:
                category = "Service Installation"
            elif "4698" in event_id or "schtasks" in details_lower or "scheduled task" in details_lower:
                category = "Scheduled Task Creation"

            records.append({
                "timestamp": ts,
                "domain_category": "Windows Event Evidence",
                "sub_category": category,
                "event_id": event_id,
                "user": user,
                "summary": f"{category} (ID: {event_id}) by {user}",
                "details": details,
                "raw_message": details
            })

        return pd.DataFrame(records)

    def parse_network_logs(self, file_content_str):
        """Parses Network connection and DNS query CSV logs."""
        try:
            df_raw = pd.read_csv(io.StringIO(file_content_str))
        except Exception:
            return pd.DataFrame()

        records = []
        cols = {c.lower(): c for c in df_raw.columns}

        for _, row in df_raw.iterrows():
            ts = str(row.get(cols.get("timestamp", "Timestamp"), datetime.now().strftime("%Y-%m-%d %H:%M:%S")))
            src_ip = str(row.get(cols.get("src_ip", "Src_IP"), row.get(cols.get("source_ip", "Source_IP"), "192.168.1.100")))
            dst_ip = str(row.get(cols.get("dst_ip", "Dst_IP"), row.get(cols.get("dest_ip", "Dest_IP"), "10.0.0.1")))
            dst_port = str(row.get(cols.get("dst_port", "Dst_Port"), row.get(cols.get("port", "Port"), "80")))
            protocol = str(row.get(cols.get("protocol", "Protocol"), "TCP"))
            bytes_sent = int(row.get(cols.get("bytes_sent", "Bytes_Sent"), row.get(cols.get("bytes", "Bytes"), 0)))
            details = str(row.get(cols.get("details", "Details"), f"{protocol} {src_ip} -> {dst_ip}:{dst_port} ({bytes_sent} bytes)"))

            # Categorize Network Indicators
            category = "Unusual Network Connection"
            details_lower = details.lower()

            if bytes_sent > 10000000 or "exfiltration" in details_lower:
                category = "Data Exfiltration / Large Transfer"
            elif "dns" in protocol.lower() or "tunnel" in details_lower or ".b32." in details_lower:
                category = "DNS Tunneling"
            elif "scan" in details_lower or "nmap" in details_lower or "syn_sent" in details_lower:
                category = "Port Scanning"
            elif "reverse" in details_lower or "shell" in details_lower or dst_port in ["4444", "5555", "1337"]:
                category = "Reverse Shell / C2 Traffic"
            elif "malicious" in details_lower or "blacklisted" in details_lower:
                category = "Communication with Malicious IP"

            records.append({
                "timestamp": ts,
                "domain_category": "Network Evidence",
                "sub_category": category,
                "source_ip": src_ip,
                "dest_ip": dst_ip,
                "bytes_sent": bytes_sent,
                "summary": f"{category}: {src_ip} -> {dst_ip}:{dst_port}",
                "details": details,
                "raw_message": details
            })

        return pd.DataFrame(records)

    def parse_memory_logs(self, file_content_str):
        """Parses Volatility/Memory Forensics CSV exports."""
        try:
            df_raw = pd.read_csv(io.StringIO(file_content_str))
        except Exception:
            return pd.DataFrame()

        records = []
        cols = {c.lower(): c for c in df_raw.columns}

        for _, row in df_raw.iterrows():
            ts = str(row.get(cols.get("timestamp", "Timestamp"), datetime.now().strftime("%Y-%m-%d %H:%M:%S")))
            process_name = str(row.get(cols.get("process", "Process"), row.get(cols.get("name", "Name"), "unknown.exe")))
            pid = str(row.get(cols.get("pid", "PID"), "0"))
            details = str(row.get(cols.get("details", "Details"), f"PID: {pid} Process: {process_name}"))

            category = "Suspicious Process"
            details_lower = details.lower()

            if "lsass" in process_name.lower() or "dump" in details_lower or "mimikatz" in details_lower:
                category = "Credential Dumping"
            elif "injection" in details_lower or "virtualalloc" in details_lower:
                category = "Process / DLL Injection"
            elif "hidden" in details_lower or "unlinked" in details_lower:
                category = "Hidden Process"
            elif "service" in details_lower or "unauthorized" in details_lower:
                category = "Unauthorized Service"

            records.append({
                "timestamp": ts,
                "domain_category": "Memory Evidence",
                "sub_category": category,
                "process_name": process_name,
                "pid": pid,
                "summary": f"{category}: {process_name} (PID {pid})",
                "details": details,
                "raw_message": details
            })

        return pd.DataFrame(records)

    def is_consolidated_csv(self, file_content_str):
        """Detects if file content is a consolidated 6-column forensic evidence CSV."""
        if not file_content_str or not str(file_content_str).strip():
            return False
        lines = [line.strip() for line in str(file_content_str).splitlines() if line.strip()]
        if not lines:
            return False
        header_line = lines[0].lower()
        keywords = ["sub-category", "user", "evidence summary", "source ip", "destination ip"]
        return sum(1 for kw in keywords if kw in header_line) >= 3

    def parse_consolidated_csv(self, file_content_str):
        """
        Parses a Consolidated 6-Column Forensic CSV and dispatches records into 5 domain DataFrames:
        auth_df, browser_df, win_df, net_df, mem_df
        """
        if not self.is_consolidated_csv(file_content_str):
            return False, pd.DataFrame(), pd.DataFrame(), pd.DataFrame(), pd.DataFrame(), pd.DataFrame(), {}

        try:
            df_raw = pd.read_csv(io.StringIO(file_content_str), on_bad_lines='skip', engine='python')
        except Exception:
            return False, pd.DataFrame(), pd.DataFrame(), pd.DataFrame(), pd.DataFrame(), pd.DataFrame(), {}

        if df_raw.empty:
            return False, pd.DataFrame(), pd.DataFrame(), pd.DataFrame(), pd.DataFrame(), pd.DataFrame(), {}

        cols = {str(c).lower().strip(): c for c in df_raw.columns}

        auth_recs, browser_recs, win_recs, net_recs, mem_recs = [], [], [], [], []

        for _, row in df_raw.iterrows():
            ts_val = row.get(cols.get("timestamp"), row.get(cols.get("date"), datetime.now().strftime("%Y-%m-%d %H:%M:%S")))
            ts = str(ts_val) if pd.notna(ts_val) else datetime.now().strftime("%Y-%m-%d %H:%M:%S")

            sub_val = row.get(cols.get("sub-category indicator"), row.get(cols.get("sub_category"), row.get(cols.get("indicator"), "Forensic Indicator")))
            sub = str(sub_val) if pd.notna(sub_val) else "Forensic Indicator"

            user_val = row.get(cols.get("user / entity"), row.get(cols.get("user"), row.get(cols.get("entity"), "SYSTEM")))
            user = str(user_val) if pd.notna(user_val) else "SYSTEM"

            det_val = row.get(cols.get("evidence summary details"), row.get(cols.get("summary"), row.get(cols.get("details"), f"{sub} event")))
            det = str(det_val) if pd.notna(det_val) else f"{sub} event"

            src_val = row.get(cols.get("source ip"), row.get(cols.get("source_ip"), row.get(cols.get("src_ip"), "127.0.0.1")))
            src = str(src_val) if pd.notna(src_val) else "127.0.0.1"

            dst_val = row.get(cols.get("destination ip"), row.get(cols.get("destination_ip"), row.get(cols.get("dst_ip"), "10.0.0.1")))
            dst = str(dst_val) if pd.notna(dst_val) else "10.0.0.1"

            text = f"{sub.lower()} {det.lower()}"

            if any(k in text for k in ["login", "auth", "lockout", "password spray", "brute", "vpn"]):
                status = "FAILURE" if any(k in text for k in ["failed", "lockout", "spray", "brute", "invalid"]) else "SUCCESS"
                auth_recs.append({
                    "timestamp": ts, "user": user, "source_ip": src, "service": "auth_service",
                    "event_type": sub, "status": status, "raw_message": det
                })
            elif any(k in text for k in ["browser", "dark web", "tor", "phishing", "download", "url", "web", "email"]):
                browser_recs.append({
                    "timestamp": ts, "browser": "Browser History CSV", "url": det if "http" in det.lower() else f"http://{src}/{sub}",
                    "domain": src, "title": f"{sub}: {det[:40]}", "visit_count": 1, "category": sub
                })
            elif any(k in text for k in ["dns", "network", "exfiltration", "c2", "reverse shell", "scan", "firewall", "botnet", "lateral", "rdp"]):
                net_recs.append({
                    "timestamp": ts, "sub_category": sub, "source_ip": src, "dest_ip": dst,
                    "bytes_sent": 15000000 if "exfiltration" in text else 2048, "details": det, "summary": f"{sub}: {src} -> {dst}"
                })
            elif any(k in text for k in ["credential", "lsass", "dump", "injection", "process", "memory"]):
                mem_recs.append({
                    "timestamp": ts, "sub_category": sub, "process_name": "lsass.exe" if "lsass" in text else "process.exe",
                    "pid": "2048", "details": det, "summary": f"{sub}: {det}"
                })
            else:
                win_recs.append({
                    "timestamp": ts, "sub_category": sub, "event_id": "4104" if "powershell" in text else ("4657" if "registry" in text else "1000"),
                    "user": user, "details": det, "summary": f"{sub}: {det}"
                })

        auth_df = pd.DataFrame(auth_recs)
        browser_df = pd.DataFrame(browser_recs)
        win_df = pd.DataFrame(win_recs)
        net_df = pd.DataFrame(net_recs)
        mem_df = pd.DataFrame(mem_recs)

        stats = {
            "total_records": len(df_raw),
            "auth_count": len(auth_df),
            "browser_count": len(browser_df),
            "win_count": len(win_df),
            "net_count": len(net_df),
            "mem_count": len(mem_df)
        }

        return True, auth_df, browser_df, win_df, net_df, mem_df, stats

