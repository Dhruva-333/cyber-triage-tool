import os
import pickle
import pandas as pd
import numpy as np
from pathlib import Path
from typing import Dict, Any, List, Tuple
from config import BASE_DIR, WEIGHT_ANOMALY, WEIGHT_RULES, WEIGHT_SEVERITY, SCORE_CRITICAL, SCORE_WARNING

MODEL_PATH = BASE_DIR / "cyber_model.pkl"

class ThreatScorer:
    """Calculates overall Threat Scores (0-100) and evidence priority tags."""

    def __init__(self):
        self.rf_model = None
        if MODEL_PATH.exists():
            try:
                with open(MODEL_PATH, "rb") as f:
                    self.rf_model = pickle.load(f)
            except Exception as e:
                print(f"Could not load cyber_model.pkl: {e}")

    def score_auth_event(self, row: pd.Series, anomaly_score: float) -> Tuple[float, str, List[str]]:
        """Calculates threat score (0-100), risk level, and triggered rules for an auth event."""
        rules_triggered = []
        rule_score = 0.0

        if str(row.get('status', '')).upper() == 'FAILURE':
            rules_triggered.append("Failed Password Attempt")
            rule_score += 30.0

        if 'Privilege' in str(row.get('event_type', '')) or 'Sudo' in str(row.get('event_type', '')):
            rules_triggered.append("Sudo Privilege Escalation")
            rule_score += 40.0

        # Check off-hours (between 10 PM and 6 AM)
        ts_str = str(row.get('timestamp', ''))
        try:
            hour = pd.to_datetime(ts_str).hour
            if hour < 6 or hour > 22:
                rules_triggered.append("Off-Hours Activity (Night)")
                rule_score += 20.0
        except Exception:
            pass

        rf_prob = 0.0
        if self.rf_model and 'hour' in row:
            try:
                features = [[
                    row.get('hour', 12),
                    1 if (row.get('hour', 12) < 6 or row.get('hour', 12) > 22) else 0,
                    1 if str(row.get('status', '')).upper() == 'FAILURE' else 0,
                    1 if 'Privilege' in str(row.get('event_type', '')) else 0,
                    row.get('ip_frequency', 1),
                    row.get('user_frequency', 1),
                    row.get('failed_attempts', 0)
                ]]
                probs = self.rf_model.predict_proba(features)
                rf_prob = probs[0][1] * 100.0 # Prob of suspicious
            except Exception:
                rf_prob = 0.0

        total_score = (
            (WEIGHT_ANOMALY * (anomaly_score * 100.0)) +
            (WEIGHT_RULES * min(rule_score, 100.0)) +
            (WEIGHT_SEVERITY * rf_prob)
        )

        total_score = float(min(max(total_score, 0.0), 100.0))

        if total_score >= SCORE_CRITICAL:
            risk_level = "CRITICAL"
        elif total_score >= SCORE_WARNING:
            risk_level = "WARNING"
        else:
            risk_level = "INFORMATIONAL"

        return round(total_score, 1), risk_level, rules_triggered

    def score_browser_event(self, row: pd.Series) -> Tuple[float, str, List[str]]:
        """Calculates threat score for browser history event based on domain & keyword heuristics."""
        from config import SUSPICIOUS_KEYWORDS

        rules_triggered = []
        score = 0.0

        text = f"{row.get('url', '')} {row.get('page_title', '')} {row.get('search_query', '')}".lower()
        matched_kw = [kw for kw in SUSPICIOUS_KEYWORDS if kw in text]

        if matched_kw:
            rules_triggered.append(f"Suspicious Keywords: {', '.join(matched_kw)}")
            score += len(matched_kw) * 35.0

        if "onion" in str(row.get('domain', '')).lower() or "dark" in str(row.get('domain', '')).lower():
            rules_triggered.append("Darkweb / Tor Domain Access")
            score += 50.0

        score = float(min(max(score, 0.0), 100.0))

        if score >= SCORE_CRITICAL:
            risk_level = "CRITICAL"
        elif score >= SCORE_WARNING:
            risk_level = "WARNING"
        else:
            risk_level = "INFORMATIONAL"

        return round(score, 1), risk_level, rules_triggered
