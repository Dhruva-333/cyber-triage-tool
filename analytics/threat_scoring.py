import pandas as pd
import numpy as np
from datetime import datetime
import os
import sys

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from config import (
    WEIGHT_HEURISTIC,
    WEIGHT_ML_ANOMALY,
    SUSPICIOUS_KEYWORDS,
    HIGH_RISK_COMMANDS,
    PRIORITY_THRESHOLDS
)

class ThreatScorer:
    """Calculates overall Threat Scores (0 to 100) combining heuristic cybersecurity rules & ML anomaly scores."""

    def score_auth_logs(self, df):
        if df.empty:
            return df

        df = df.copy()
        heuristic_scores = []

        # Calculate IP failure frequencies for brute-force pattern detection
        ip_fail_counts = df[df["status"] == "FAILURE"]["source_ip"].value_counts().to_dict()

        for idx, row in df.iterrows():
            score = 0.0
            
            # Rule 1: Failed Login Attempt
            if str(row.get("status")).upper() == "FAILURE":
                score += 25.0
                
            # Rule 2: Brute Force High Frequency from Single IP (> 5 failures)
            ip = str(row.get("source_ip"))
            if ip_fail_counts.get(ip, 0) >= 5:
                score += 35.0
                
            # Rule 3: High Privilege Targets (root / admin / administrator)
            user = str(row.get("user")).lower()
            if user in ["root", "admin", "administrator", "postgres", "system"]:
                score += 20.0

            # Rule 4: Suspicious Sudo Commands
            raw_msg = str(row.get("raw_message")).lower()
            for cmd in HIGH_RISK_COMMANDS:
                if cmd in raw_msg:
                    score += 30.0
                    break

            # Rule 5: Off-Hours Activity (11 PM - 5 AM)
            try:
                dt = datetime.strptime(str(row["timestamp"]), "%Y-%m-%d %H:%M:%S")
                if dt.hour >= 23 or dt.hour <= 5:
                    score += 15.0
            except Exception:
                pass

            heuristic_scores.append(min(100.0, score))

        df["heuristic_score"] = heuristic_scores
        
        # Combine Heuristic Score (60%) + ML Anomaly Score scaled to 100 (40%)
        ml_scaled = df["anomaly_score"].fillna(0.0) * 100.0
        final_scores = (df["heuristic_score"] * WEIGHT_HEURISTIC) + (ml_scaled * WEIGHT_ML_ANOMALY)
        df["threat_score"] = np.round(np.clip(final_scores, 0, 100), 1)

        # Assign Priority Levels
        df["priority"] = df["threat_score"].apply(self._assign_priority)
        return df

    def score_browser_history(self, df):
        if df.empty:
            return df

        df = df.copy()
        heuristic_scores = []

        for idx, row in df.iterrows():
            score = 0.0
            cat = str(row.get("category"))
            url = str(row.get("url")).lower()
            title = str(row.get("title")).lower()
            text = f"{url} {title}"

            # Category-based heuristic rules
            if cat == "Darkweb / TOR Relay":
                score += 70.0
            elif cat == "Hacking Tool / Exploit Repo":
                score += 65.0
            elif cat == "Phishing / Suspicious Portal":
                score += 60.0
            elif cat == "Cloud Paste / Exfiltration Site":
                score += 45.0

            # Explicit Keyword heuristic rules
            for kw in SUSPICIOUS_KEYWORDS["darkweb_tor"]:
                if kw in text:
                    score += 25.0
                    break
            for kw in SUSPICIOUS_KEYWORDS["hacking_tools"]:
                if kw in text:
                    score += 25.0
                    break
            for kw in SUSPICIOUS_KEYWORDS["phishing_malware"]:
                if kw in text:
                    score += 20.0
                    break

            heuristic_scores.append(min(100.0, score))

        df["heuristic_score"] = heuristic_scores

        ml_scaled = df["anomaly_score"].fillna(0.0) * 100.0
        final_scores = (df["heuristic_score"] * WEIGHT_HEURISTIC) + (ml_scaled * WEIGHT_ML_ANOMALY)
        df["threat_score"] = np.round(np.clip(final_scores, 0, 100), 1)

        df["priority"] = df["threat_score"].apply(self._assign_priority)
        return df

    def _assign_priority(self, score):
        if score >= PRIORITY_THRESHOLDS["CRITICAL"]:
            return "CRITICAL"
        elif score >= PRIORITY_THRESHOLDS["HIGH"]:
            return "HIGH"
        elif score >= PRIORITY_THRESHOLDS["MEDIUM"]:
            return "MEDIUM"
        else:
            return "LOW"
