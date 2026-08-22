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
        """Parses browser history provided in CSV format with robust tokenization & bad line handling."""
        import io
        if not file_content_str or not str(file_content_str).strip():
            return pd.DataFrame()

        file_str = str(file_content_str)
        lines = file_str.splitlines()

        # Detect the actual CSV header row skipping title or metadata lines
        header_idx = 0
        for i, line in enumerate(lines):
            line_str = line.strip()
            if not line_str or line_str.startswith("#"):
                continue
            if "," in line_str or "\t" in line_str or ";" in line_str:
                header_idx = i
                break

        clean_content = "\n".join(lines[header_idx:])

        try:
            df_raw = pd.read_csv(io.StringIO(clean_content), on_bad_lines='skip', engine='python')
        except Exception:
            try:
                df_raw = pd.read_csv(io.StringIO(clean_content), on_bad_lines='skip')
            except Exception:
                try:
                    df_raw = pd.read_csv(io.StringIO(file_str), on_bad_lines='skip', engine='python')
                except Exception:
                    df_raw = pd.DataFrame()

        records = []
        if df_raw.empty:
            return pd.DataFrame(records)

        cols = {str(c).lower().strip(): c for c in df_raw.columns}

        for _, row in df_raw.iterrows():
            ts_val = row.get(cols.get("timestamp"), row.get(cols.get("date"), datetime.now().strftime("%Y-%m-%d %H:%M:%S")))
            ts = str(ts_val) if pd.notna(ts_val) else datetime.now().strftime("%Y-%m-%d %H:%M:%S")

            url_val = row.get(cols.get("url"), row.get(cols.get("evidence summary details"), "http://unknown.domain"))
            url = str(url_val) if pd.notna(url_val) else "http://unknown.domain"

            title_val = row.get(cols.get("title"), row.get(cols.get("evidence summary details"), "Unknown Page Title"))
            title = str(title_val) if pd.notna(title_val) else "Unknown Page Title"

            vc_val = row.get(cols.get("visit_count"), 1)
            try:
                vc = int(vc_val) if pd.notna(vc_val) else 1
            except Exception:
                vc = 1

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
