import sqlite3
import pandas as pd
import tempfile
import os
import sys
from urllib.parse import urlparse
from datetime import datetime

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from config import SUSPICIOUS_KEYWORDS

class BrowserHistoryParser:
    """Parses Chromium/Firefox SQLite history databases or CSV history exports."""

    def parse_sqlite_bytes(self, file_bytes):
        """Reads a Chromium/Firefox SQLite History database directly from raw bytes."""
        records = []
        with tempfile.NamedTemporaryFile(delete=False, suffix=".sqlite") as tmp:
            tmp.write(file_bytes)
            tmp_path = tmp.name

        try:
            conn = sqlite3.connect(tmp_path)
            cursor = conn.cursor()
            
            # Check if Chrome structure
            cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='urls';")
            if cursor.fetchone():
                query = """
                SELECT datetime(last_visit_time/1000000-11644473600, 'unixepoch', 'localtime') as visit_time,
                       url, title, visit_count
                FROM urls ORDER BY last_visit_time DESC LIMIT 2000;
                """
                df = pd.read_sql_query(query, conn)
                for _, row in df.iterrows():
                    records.append(self._process_row(row["visit_time"], row["url"], row["title"], row["visit_count"], "Chrome/Edge SQLite"))
            else:
                # Check Firefox structure
                cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='moz_places';")
                if cursor.fetchone():
                    query = """
                    SELECT datetime(last_visit_date/1000000, 'unixepoch', 'localtime') as visit_time,
                           url, title, visit_count
                    FROM moz_places ORDER BY last_visit_date DESC LIMIT 2000;
                    """
                    df = pd.read_sql_query(query, conn)
                    for _, row in df.iterrows():
                        records.append(self._process_row(row["visit_time"], row["url"], row["title"], row["visit_count"], "Firefox SQLite"))
            conn.close()
        except Exception as e:
            print(f"Error parsing SQLite History: {e}")
        finally:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)

        return pd.DataFrame(records)

    def parse_csv_content(self, file_content_str):
        """Parses browser history provided in CSV format."""
        import io
        df_raw = pd.read_csv(io.StringIO(file_content_str))
        records = []
        
        cols = {c.lower(): c for c in df_raw.columns}
        
        for _, row in df_raw.iterrows():
            ts = str(row.get(cols.get("timestamp", "Timestamp"), row.get(cols.get("date", "Date"), datetime.now().strftime("%Y-%m-%d %H:%M:%S"))))
            url = str(row.get(cols.get("url", "Url"), "http://unknown.domain"))
            title = str(row.get(cols.get("title", "Title"), "Unknown Page Title"))
            vc = int(row.get(cols.get("visit_count", "Visit_Count"), 1))
            
            records.append(self._process_row(ts, url, title, vc, "Browser CSV"))

        return pd.DataFrame(records)

    def _process_row(self, timestamp, url, title, visit_count, source_type):
        domain = self._extract_domain(url)
        category = self._categorize_url(url, title)
        
        return {
            "timestamp": str(timestamp) if timestamp else datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "browser": source_type,
            "url": str(url),
            "domain": domain,
            "title": str(title) if pd.notna(title) else domain,
            "visit_count": int(visit_count) if pd.notna(visit_count) else 1,
            "category": category
        }

    def _extract_domain(self, url):
        try:
            parsed = urlparse(url)
            return parsed.netloc if parsed.netloc else parsed.path.split("/")[0]
        except Exception:
            return "unknown_domain"

    def _categorize_url(self, url, title):
        text_lower = f"{str(url).lower()} {str(title).lower()}"
        
        for category, keywords in SUSPICIOUS_KEYWORDS.items():
            for kw in keywords:
                if kw in text_lower:
                    if category == "darkweb_tor":
                        return "Darkweb / TOR Relay"
                    elif category == "hacking_tools":
                        return "Hacking Tool / Exploit Repo"
                    elif category == "data_exfiltration":
                        return "Cloud Paste / Exfiltration Site"
                    elif category == "phishing_malware":
                        return "Phishing / Suspicious Portal"
                    
        if any(w in text_lower for w in ["google", "bing", "duckduckgo", "yahoo", "search"]):
            return "Search Engine"
        elif any(w in text_lower for w in ["github", "gitlab", "stackoverflow", "docs"]):
            return "Development & Research"
        elif any(w in text_lower for w in ["youtube", "twitter", "facebook", "reddit"]):
            return "Social / Media"

        return "General Browsing"
