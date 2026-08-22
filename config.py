import os
from pathlib import Path

# Base paths
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")
DB_PATH = os.path.join(DATA_DIR, "forensics_triage.db")
DATABASE_PATH = Path(DB_PATH)

os.makedirs(DATA_DIR, exist_ok=True)

# Risk Thresholds (0 to 100)
PRIORITY_THRESHOLDS = {
    "CRITICAL": 80,
    "HIGH": 60,
    "MEDIUM": 35,
    "LOW": 0
}

# Scoring Weights
WEIGHT_HEURISTIC = 0.6
WEIGHT_ML_ANOMALY = 0.4

# High-Risk / Darkweb / Malicious Keywords for Browser History Analysis
SUSPICIOUS_KEYWORDS = {
    "darkweb_tor": ["onion", "torproject", "tor-browser", "darknet", "silkroad", "dread", "monero"],
    "hacking_tools": ["mimikatz", "nmap", "metasploit", "burpsuite", "sqlmap", "cobaltstrike", "hydra", "hashcat", "aircrack", "wireshark"],
    "data_exfiltration": ["pastebin", "mega.nz", "anonfiles", "tempfile", "mediafire", "gofile", "dropmefiles", "sendspace"],
    "phishing_malware": ["account-verify", "login-update", "secure-bank", "credential-reset", "free-crypto", "wallet-connect", "keygen", "crack"]
}

# Suspicious Linux Commands / Auth Services
SUSPICIOUS_SERVICES = ["sudo", "su", "sshd", "rdp", "polkitd"]
HIGH_RISK_COMMANDS = ["/bin/bash", "chmod +x", "nc", "netcat", "wget", "curl", "shadow", "passwd", "base64", "eval"]

# Visual Theme Configuration for Dashboard
UI_COLORS = {
    "CRITICAL": "#EF4444", # Vibrant Red
    "HIGH": "#3B82F6",     # Bright Blue
    "MEDIUM": "#FACC15",   # Amber Yellow
    "LOW": "#22C55E",      # Emerald Green
    "BG_DARK": "#0E1117",   # Dark Slate Background
    "CARD_BG": "#1E222D",   # Card Container Background
    "ACCENT": "#00F2FE"    # Electric Cyan Accent
}
