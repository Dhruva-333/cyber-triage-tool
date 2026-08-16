import pandas as pd
import numpy as np
from typing import Tuple, List, Dict, Any
from config import SUSPICIOUS_KEYWORDS

class ForensicFeatureExtractor:
    """Extracts numerical & categorical ML features from auth logs and browser events."""

    @staticmethod
    def extract_auth_features(auth_df: pd.DataFrame) -> pd.DataFrame:
        """Extracts features for authentication anomaly detection."""
        if auth_df.empty:
            return pd.DataFrame()

        df = auth_df.copy()
        df['dt'] = pd.to_datetime(df['timestamp'], errors='coerce')
        df['hour'] = df['dt'].dt.hour.fillna(12)
        df['is_off_hours'] = df['hour'].apply(lambda h: 1 if (h < 6 or h > 22) else 0)
        df['is_failure'] = df['status'].apply(lambda s: 1 if str(s).upper() == 'FAILURE' else 0)
        df['is_priv_esc'] = df['event_type'].apply(lambda e: 1 if 'Privilege' in str(e) or 'Sudo' in str(e) else 0)

        # Count events per IP and username
        ip_counts = df['ip_address'].value_counts().to_dict()
        user_counts = df['username'].value_counts().to_dict()

        df['ip_frequency'] = df['ip_address'].map(ip_counts).fillna(1)
        df['user_frequency'] = df['username'].map(user_counts).fillna(1)

        return df[['hour', 'is_off_hours', 'is_failure', 'is_priv_esc', 'ip_frequency', 'user_frequency']]

    @staticmethod
    def extract_browser_features(browser_df: pd.DataFrame) -> pd.DataFrame:
        """Extracts features for browser history anomaly & threat analysis."""
        if browser_df.empty:
            return pd.DataFrame()

        df = browser_df.copy()
        
        def check_suspicious_keywords(url_or_title):
            text = str(url_or_title).lower()
            return sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in text)

        df['suspicious_kw_count'] = df.apply(
            lambda r: check_suspicious_keywords(f"{r['url']} {r['page_title']} {r['search_query']}"), axis=1
        )
        df['url_length'] = df['url'].apply(lambda u: len(str(u)))
        df['visit_count'] = df['visit_count'].fillna(1).astype(int)

        return df[['suspicious_kw_count', 'url_length', 'visit_count']]
