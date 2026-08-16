import os
import random
from datetime import datetime, timedelta

def generate_sample_auth_log():
    """Generates synthetic Linux auth.log containing 50+ realistic authentication events."""
    base_time = datetime.now().replace(hour=9, minute=0, second=0, microsecond=0)
    lines = []
    
    # 1. Normal morning activity (09:00 - 09:10)
    for i in range(8):
        t = (base_time + timedelta(minutes=i)).strftime("%b %d %H:%M:%S")
        lines.append(f"{t} DFIR-NODE-01 sshd[1024]: Accepted password for dhruva from 192.168.1.50 port {54320+i} ssh2")
        lines.append(f"{t} DFIR-NODE-01 sudo:     dhruva : TTY=pts/0 ; PWD=/home/dhruva ; USER=root ; COMMAND=/usr/bin/apt update")

    # 2. SSH Brute Force Attack & Failed Logins (09:11 - 09:25)
    attack_time = base_time + timedelta(minutes=11)
    suspicious_ip = "185.220.101.5"
    target_users = ["root", "admin", "postgres", "guest", "oracle", "user1", "developer", "test"]
    for i in range(25):
        t = (attack_time + timedelta(seconds=i*30)).strftime("%b %d %H:%M:%S")
        user = target_users[i % len(target_users)]
        lines.append(f"{t} DFIR-NODE-01 sshd[2048]: Failed password for invalid user {user} from {suspicious_ip} port {40000+i} ssh2")

    # 3. Account Lockouts (09:24)
    lock_time = base_time + timedelta(minutes=24)
    lines.append(f"{lock_time.strftime('%b %d %H:%M:%S')} DFIR-NODE-01 pam_tally2[2055]: user root (0) account locked due to 5 failed logins")

    # 4. Successful Compromise (09:26)
    comp_time = base_time + timedelta(minutes=26)
    lines.append(f"{comp_time.strftime('%b %d %H:%M:%S')} DFIR-NODE-01 sshd[2060]: Accepted password for root from {suspicious_ip} port 49152 ssh2")
    lines.append(f"{comp_time.strftime('%b %d %H:%M:%S')} DFIR-NODE-01 sudo:     root : TTY=pts/1 ; PWD=/root ; USER=root ; COMMAND=/bin/bash")
    lines.append(f"{comp_time.strftime('%b %d %H:%M:%S')} DFIR-NODE-01 sudo:     root : TTY=pts/1 ; PWD=/root ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow")

    # 5. Subsequent admin session commands (10:00 - 16:00)
    for i in range(10):
        t = (base_time + timedelta(hours=1, minutes=i*30)).strftime("%b %d %H:%M:%S")
        lines.append(f"{t} DFIR-NODE-01 sudo:     root : TTY=pts/2 ; PWD=/tmp ; USER=root ; COMMAND=/bin/chmod +x /tmp/payload.exe")

    return "\n".join(lines)

def generate_sample_browser_csv():
    """Generates synthetic Browser & Download History CSV containing 45+ records."""
    base_time = datetime.now().replace(hour=9, minute=0, second=0, microsecond=0)
    rows = ["timestamp,url,title,visit_count"]

    # Routine browsing (09:00 - 09:30)
    normal_sites = [
        ("https://www.google.com/search?q=streamlit+docs", "Google Search - Streamlit Docs", 3),
        ("https://docs.streamlit.io/library/api-reference", "Streamlit API Reference", 5),
        ("https://github.com/streamlit/streamlit", "GitHub - streamlit/streamlit", 2),
        ("https://stackoverflow.com/questions/555123", "Stack Overflow - Python SQLite Guidance", 4),
        ("https://www.bing.com/search?q=cyber+forensics+tools", "Bing Search - Cyber Forensics Tools", 2),
        ("https://cve.mitre.org/cve/", "CVE - Common Vulnerabilities and Exposures", 1),
        ("https://www.virustotal.com/gui/home/upload", "VirusTotal - File Analysis", 3)
    ]
    for idx, (url, title, count) in enumerate(normal_sites * 3):
        t_str = (base_time + timedelta(minutes=idx*10)).strftime("%Y-%m-%d %H:%M:%S")
        rows.append(f'"{t_str}","{url}","{title}",{count}')

    # Suspicious & Malicious Web Events (09:35 - 16:30)
    malicious_events = [
        (35, "https://github.com/gentilkiwi/mimikatz/releases/download/2.2.0/mimikatz_trunk.zip", "Releases · gentilkiwi/mimikatz · GitHub (Download History)", 1),
        (40, "https://darknet-market.onion.pet/login", "SilkRoad 3.0 Marketplace Login Portal (TOR / Dark Web Access)", 2),
        (55, "https://account-verify-secure-bank-login.com/auth", "Phishing Website: Verify Account Credentials", 3),
        (120, "https://anonfiles.com/download/invoice_malicious.pdf.exe", "Download History: Malicious Executable Payload", 1),
        (210, "https://pastebin.com/raw/exfiltrated_db_credentials", "Pastebin - Raw Confidential Database Dump (Data Collection)", 2),
        (360, "https://mega.nz/file/exfil_archive_stage1.zip", "Mega Cloud Storage Upload: Data Exfiltration Archive", 1)
    ]

    for offset_mins, url, title, count in malicious_events * 4:
        t_str = (base_time + timedelta(minutes=offset_mins)).strftime("%Y-%m-%d %H:%M:%S")
        rows.append(f'"{t_str}","{url}","{title}",{count}')

    return "\n".join(rows)

def generate_sample_windows_events_csv():
    """Generates synthetic Windows Event CSV log containing 55+ realistic security records."""
    base_time = datetime.now().replace(hour=9, minute=0, second=0, microsecond=0)
    rows = ["Timestamp,Event_ID,Task,User,Details"]

    win_events = [
        # Normal System Events
        (5, "7036", "Service State Change", "SYSTEM", "The Windows Update service entered the running state."),
        (10, "4624", "Successful Logon", "dhruva", "An account was successfully logged on. LogonType: 2 (Interactive)"),
        (15, "4672", "Special Privileges Assigned", "dhruva", "Special privileges assigned to new logon session for user dhruva."),

        # Attack Stage Events
        (32, "4104", "PowerShell Commands", "SYSTEM", "ScriptBlock Logging: powershell.exe -Enc ExecutionPolicy Bypass -Command Invoke-Mimikatz"),
        (35, "4688", "Process Execution", "dhruva", "New Process Created: C:\\Windows\\System32\\cmd.exe /c powershell -ExecutionPolicy Bypass"),
        (45, "5001", "Windows Defender Disabled", "Administrator", "Windows Defender Real-Time Protection Status Changed to DISABLED by Administrator"),
        (60, "4657", "Registry Changes", "SYSTEM", "Registry Run Key Added: HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\BackdoorPayload"),
        (75, "7045", "Persistence Mechanisms", "SYSTEM", "New Service Installed: Name=PwnService Path=C:\\Windows\\Temp\\payload.exe"),
        (90, "4698", "Scheduled Tasks", "SYSTEM", "Scheduled Task Created: TaskName=\\Microsoft\\Windows\\MaintenanceScript Path=C:\\Windows\\Temp\\backdoor.bat"),
        (105, "4720", "User Creation", "Administrator", "A user account was created: TargetUserName=backdoor_admin"),
        (120, "4728", "Privilege Escalation", "Administrator", "A member was added to a security-enabled global group: GroupName=Administrators Target=backdoor_admin"),
        (180, "4663", "File Creation", "SYSTEM", "An attempt was made to access an object: FilePath=C:\\Users\\Public\\passwords.txt Accesses=WriteData"),
        (210, "4660", "File Deletion", "SYSTEM", "An object was deleted: FilePath=C:\\Windows\\System32\\winevt\\Logs\\Security.evtx"),
        (300, "1102", "Log Cleared", "Administrator", "The audit log was cleared by Administrator"),
        (330, "1486", "Ransomware Activity", "SYSTEM", "Volume Shadow Copy Service process vssadmin.exe executed: vssadmin delete shadows /all /quiet")
    ]

    # Replicate events across timeline to hit 55+ records
    for idx, (offset_mins, eid, task, user, details) in enumerate(win_events * 4):
        t_str = (base_time + timedelta(minutes=offset_mins + (idx * 2))).strftime("%Y-%m-%d %H:%M:%S")
        rows.append(f'"{t_str}","{eid}","{task}","{user}","{details}"')

    return "\n".join(rows)

def generate_sample_network_csv():
    """Generates synthetic Network Connections & Firewall CSV containing 45+ records."""
    base_time = datetime.now().replace(hour=9, minute=0, second=0, microsecond=0)
    rows = ["Timestamp,Src_IP,Dst_IP,Dst_Port,Protocol,Bytes_Sent,Details"]

    net_events = [
        # Normal Traffic
        (2, "192.168.1.100", "8.8.8.8", "53", "UDP", 128, "DNS Request: Query google.com A record"),
        (5, "192.168.1.100", "142.250.190.46", "443", "HTTPS", 4096, "HTTPS Web Browsing traffic"),

        # Network Attack Events
        (12, "185.220.101.5", "192.168.1.100", "22", "TCP", 512, "Firewall Event: SSH SYN packet dropped"),
        (20, "192.168.1.100", "192.168.1.1", "80", "TCP", 1024, "Port Scanning: Nmap SYN scan across internal subnet 192.168.1.0/24"),
        (38, "192.168.1.100", "185.220.101.5", "4444", "TCP", 2048, "Network Connections: Reverse Shell Connection Established to C2 Server"),
        (110, "192.168.1.100", "10.0.0.12", "3389", "TCP", 8192, "Lateral Movement: RDP session initiated to Domain Controller SRV-DC-01"),
        (200, "192.168.1.100", "b32.exfil.attacker-c2.com", "53", "UDP", 4096, "DNS Requests: DNS Tunneling Query b32.exfil.attacker-c2.com"),
        (320, "192.168.1.100", "198.51.100.42", "443", "HTTPS", 18500000, "Data Exfiltration: Large Outbound Data Transfer to External IP (18.5 MB)")
    ]

    for idx, (offset_mins, src, dst, port, proto, b_sent, details) in enumerate(net_events * 6):
        t_str = (base_time + timedelta(minutes=offset_mins + (idx * 3))).strftime("%Y-%m-%d %H:%M:%S")
        rows.append(f'"{t_str}","{src}","{dst}","{port}","{proto}",{b_sent},"{details}"')

    return "\n".join(rows)

def generate_sample_memory_csv():
    """Generates synthetic Volatility Memory Analysis CSV log containing 30+ records."""
    base_time = datetime.now().replace(hour=9, minute=0, second=0, microsecond=0)
    rows = ["Timestamp,Process,PID,Details"]

    mem_events = [
        (10, "explorer.exe", "1420", "Normal Process Execution: Windows User Shell"),
        (34, "powershell.exe", "3048", "Suspicious Process Execution: Encrypted command line flags -Enc ExecutionPolicy Bypass"),
        (50, "lsass.exe", "640", "Credential Access: Process LSASS memory read access by untrusted binary mimikatz.exe"),
        (65, "svchost.exe", "1284", "Process Injection: Unbacked executable memory region VirtualAlloc allocated in svchost.exe"),
        (150, "USBSTOR.SYS", "0", "USB Device Connections: Removable USB Storage Device Connected (VID_0951 Kingston DataTraveler)"),
        (240, "outlook.exe", "2150", "Email Attachments: Malicious attachment invoice_malicious.pdf.exe executed")
    ]

    for idx, (offset_mins, proc, pid, details) in enumerate(mem_events * 5):
        t_str = (base_time + timedelta(minutes=offset_mins + (idx * 4))).strftime("%Y-%m-%d %H:%M:%S")
        rows.append(f'"{t_str}","{proc}","{pid}","{details}"')

    return "\n".join(rows)

if __name__ == "__main__":
    print("Expanded 200+ Multi-Domain Synthetic Generator Ready.")
