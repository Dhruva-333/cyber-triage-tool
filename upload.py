import streamlit as st
import pandas as pd
import uuid
import os
import sys

from utils.hash_utils import calculate_hashes
from utils.sample_generator import (
    generate_sample_auth_log,
    generate_sample_browser_csv,
    generate_sample_windows_events_csv,
    generate_sample_network_csv,
    generate_sample_memory_csv
)
from parsers.auth_log_parser import AuthLogParser
from parsers.browser_history_parser import BrowserHistoryParser
from parsers.event_network_parser import EventNetworkParser
from analytics.ml_anomaly_detector import MLAnomalyDetector
from analytics.threat_scoring import ThreatScorer
from analytics.investigation_engine import InvestigationEngine
from database.db_handler import DatabaseHandler

class ArtifactUploader:
    """Manages evidence ingestion, hash verification, parsing, and investigation engine execution."""

    def __init__(self, db_handler=None):
        self.db = db_handler if db_handler else DatabaseHandler()
        self.auth_parser = AuthLogParser()
        self.browser_parser = BrowserHistoryParser()
        self.event_parser = EventNetworkParser()
        self.ml_detector = MLAnomalyDetector()
        self.threat_scorer = ThreatScorer()
        self.engine = InvestigationEngine()

    def render_upload_page(self):
        st.header("📂 Multi-Domain Evidence Ingestion & Investigation Pipeline")
        st.markdown("Upload digital evidence files across Authentication, Browser, Windows Events, Network, and Memory domains to run automated DFIR triage.")

        # Case Setup
        st.subheader("1. Investigation Metadata")
        col1, col2, col3 = st.columns(3)
        with col1:
            case_id = st.text_input("Case ID", value=st.session_state.get("active_case_id", f"CASE-{uuid.uuid4().hex[:6].upper()}"))
        with col2:
            case_name = st.text_input("Case / Incident Name", value=st.session_state.get("active_case_name", "Corporate Workstation Intrusion"))
        with col3:
            investigator = st.text_input("Investigator Name", value=st.session_state.get("username", "Lead Investigator"))

        st.markdown("---")

        # Upload Tabs
        st.subheader("2. Evidence Ingestion Options")
        tab1, tab2 = st.tabs(["📤 Upload Custom Evidence Files", "⚡ Load Full Attack Chain Artifacts"])

        uploaded_auth_df = pd.DataFrame()
        uploaded_browser_df = pd.DataFrame()
        uploaded_win_df = pd.DataFrame()
        uploaded_net_df = pd.DataFrame()
        uploaded_mem_df = pd.DataFrame()
        combined_bytes = b""

        with tab1:
            c1, c2, c3 = st.columns(3)
            with c1:
                st.markdown("#### 🔑 Auth & System Logs")
                auth_file = st.file_uploader("Linux auth.log / Windows CSV", type=["log", "txt", "csv"], key="auth_up")
            with c2:
                st.markdown("#### 🌐 Web History Artifacts")
                browser_file = st.file_uploader("Chrome/Firefox SQLite or CSV", type=["sqlite", "db", "csv"], key="br_up")
            with c3:
                st.markdown("#### 💻 Windows / Network Logs")
                win_file = st.file_uploader("Windows Events / Network CSV", type=["csv", "log", "txt"], key="win_up")

            if st.button("🚀 Process Custom Evidence Files", type="primary", use_container_width=True):
                if not auth_file and not browser_file and not win_file:
                    st.warning("Please upload at least one evidence file.")
                else:
                    with st.spinner("Calculating hashes and running DFIR engine..."):
                        is_consolidated = False
                        cons_stats = {}

                        # Auto-detect Consolidated Forensic CSV across uploaded files
                        for f in [auth_file, browser_file, win_file]:
                            if f and f.name.endswith(".csv"):
                                raw_str = f.getvalue().decode("utf-8", errors="ignore")
                                if self.event_parser.is_consolidated_csv(raw_str):
                                    is_cons, c_auth, c_br, c_win, c_net, c_mem, stats = self.event_parser.parse_consolidated_csv(raw_str)
                                    if is_cons:
                                        is_consolidated = True
                                        uploaded_auth_df = c_auth
                                        uploaded_browser_df = c_br
                                        uploaded_win_df = c_win
                                        uploaded_net_df = c_net
                                        uploaded_mem_df = c_mem
                                        combined_bytes += f.getvalue()
                                        cons_stats = stats
                                        break

                        if not is_consolidated:
                            if auth_file:
                                b = auth_file.getvalue()
                                combined_bytes += b
                                uploaded_auth_df = self.auth_parser.parse_content(b.decode("utf-8", errors="ignore"))
                            if browser_file:
                                b = browser_file.getvalue()
                                combined_bytes += b
                                if browser_file.name.endswith((".sqlite", ".db")):
                                    uploaded_browser_df = self.browser_parser.parse_sqlite_bytes(b)
                                else:
                                    uploaded_browser_df = self.browser_parser.parse_csv_content(b.decode("utf-8", errors="ignore"))
                            if win_file:
                                b = win_file.getvalue()
                                combined_bytes += b
                                s = b.decode("utf-8", errors="ignore")
                                uploaded_win_df = self.event_parser.parse_windows_events(s)
                                uploaded_net_df = self.event_parser.parse_network_logs(s)

                        self._run_investigation_pipeline(case_id, case_name, investigator, combined_bytes, uploaded_auth_df, uploaded_browser_df, uploaded_win_df, uploaded_net_df, uploaded_mem_df)

                        if is_consolidated and cons_stats:
                            st.success("Detected: Consolidated Forensic Evidence")
                            st.info(f"Records: {cons_stats.get('total_records', 0)} | Domains detected: Authentication ({cons_stats.get('auth_count', 0)}), Browser ({cons_stats.get('browser_count', 0)}), Windows ({cons_stats.get('win_count', 0)}), Network ({cons_stats.get('net_count', 0)}), Memory ({cons_stats.get('mem_count', 0)})")

        with tab2:
            st.info("Generates a complete multi-stage cyber attack scenario (`09:12 Failed Login → 09:14 Success Login → 09:16 PowerShell Execution → 09:18 Malware Download → 09:21 Registry Modified → 09:24 Defender Disabled → 09:30 Data Exfiltration`).")
            if st.button("🧪 Generate & Analyze Full Attack Scenario Evidence", use_container_width=True):
                with st.spinner("Generating multi-domain artifacts, running ML anomaly detection & 5W1H investigation engine..."):
                    auth_str = generate_sample_auth_log()
                    browser_str = generate_sample_browser_csv()
                    win_str = generate_sample_windows_events_csv()
                    net_str = generate_sample_network_csv()
                    mem_str = generate_sample_memory_csv()

                    combined_bytes = (auth_str + browser_str + win_str + net_str + mem_str).encode("utf-8")

                    auth_df = self.auth_parser.parse_content(auth_str)
                    browser_df = self.browser_parser.parse_csv_content(browser_str)
                    win_df = self.event_parser.parse_windows_events(win_str)
                    net_df = self.event_parser.parse_network_logs(net_str)
                    mem_df = self.event_parser.parse_memory_logs(mem_str)

                    self._run_investigation_pipeline(case_id, case_name, investigator, combined_bytes, auth_df, browser_df, win_df, net_df, mem_df)

    def _run_investigation_pipeline(self, case_id, case_name, investigator, file_bytes, auth_df, browser_df, win_df, net_df, mem_df):
        """Runs hashing, ML scoring, DB persistence, and investigation engine execution."""
        hashes = calculate_hashes(file_bytes if file_bytes else b"DEFAULT_CASE_PAYLOAD")

        self.db.clear_case_data(case_id)
        self.db.save_case(case_id, case_name, investigator, hashes["md5"], hashes["sha256"])

        # ML Scoring on Auth & Browser Data
        if not auth_df.empty:
            auth_df = self.ml_detector.detect_auth_anomalies(auth_df)
            auth_df = self.threat_scorer.score_auth_logs(auth_df)
            self.db.save_auth_logs(case_id, auth_df)

        if not browser_df.empty:
            browser_df = self.ml_detector.detect_browser_anomalies(browser_df)
            browser_df = self.threat_scorer.score_browser_history(browser_df)
            self.db.save_browser_history(case_id, browser_df)

        # Run Core Investigation Engine
        dfir_results = self.engine.analyze_investigation(auth_df, browser_df, win_df, net_df, mem_df)

        # Store Results in Session State
        st.session_state["active_case_id"] = case_id
        st.session_state["active_case_name"] = case_name
        st.session_state["case_hashes"] = hashes
        st.session_state["dfir_results"] = dfir_results
        st.session_state["prioritized_df"] = dfir_results["all_evidence_df"]

        st.success(f"✅ Ingestion & DFIR Triage Complete! Processed {len(dfir_results['all_evidence_df'])} total evidence items for Case ID: `{case_id}`")
        st.info("👉 Navigate to **📊 Threat Dashboard** or **🕵️ 5W1H Investigation** to inspect extracted findings.")
