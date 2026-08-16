import os
import sys
import pandas as pd

sys.path.append(os.path.dirname(os.path.abspath(__file__)))
from parsers.auth_log_parser import AuthLogParser
from parsers.browser_history_parser import BrowserHistoryParser

class ForensicArtifactParser:
    """
    Unified Forensic Artifact Parser Facade.
    Automatically detects artifact type (Authentication Logs or Browser History)
    and routes parsing to the appropriate backend parser.
    """

    def __init__(self):
        self.auth_parser = AuthLogParser()
        self.browser_parser = BrowserHistoryParser()

    def parse_artifact(self, filename, file_content):
        """
        Auto-detects and parses forensic artifacts from raw file bytes or string content.

        :param filename: Original name of the uploaded file (e.g. 'auth.log', 'History', 'browser_export.csv')
        :param file_content: Raw bytes or string content of the artifact
        :return: Tuple (artifact_type, DataFrame)
        """
        lower_name = filename.lower()

        # 1. SQLite Database Detection (Chrome / Firefox History DB)
        if lower_name.endswith((".sqlite", ".db", "history")) or isinstance(file_content, (bytes, bytearray)):
            if isinstance(file_content, str):
                file_bytes = file_content.encode("utf-8", errors="ignore")
            else:
                file_bytes = file_content

            # Attempt SQLite parsing first
            df_browser = self.browser_parser.parse_sqlite_bytes(file_bytes)
            if not df_browser.empty:
                return "Browser History (SQLite)", df_browser

        # 2. Text / CSV Content Analysis
        if isinstance(file_content, (bytes, bytearray)):
            text_str = file_content.decode("utf-8", errors="ignore")
        else:
            text_str = str(file_content)

        lines = text_str.strip().splitlines()
        if not lines:
            return "Unknown Artifact", pd.DataFrame()

        sample_head = "\n".join(lines[:10]).lower()

        # 3. Check for Authentication Log Indicators
        if any(term in sample_head for term in ["sshd", "failed password", "accepted password", "sudo", "eventid", "logon"]):
            df_auth = self.auth_parser.parse_content(text_str)
            return "Authentication Log", df_auth

        # 4. Check for Browser History CSV Indicators
        if any(term in sample_head for term in ["url", "title", "visit_count", "http://", "https://"]):
            df_browser = self.browser_parser.parse_csv_content(text_str)
            return "Browser History (CSV)", df_browser

        # 5. Fallback: Attempt Auth Parser then Browser Parser
        df_auth = self.auth_parser.parse_content(text_str)
        if not df_auth.empty and "event_type" in df_auth.columns:
            return "Authentication Log", df_auth

        df_browser = self.browser_parser.parse_csv_content(text_str)
        return "Browser History", df_browser
