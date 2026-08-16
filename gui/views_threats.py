import streamlit as st
import pandas as pd
import plotly.express as px
from database.db_manager import DatabaseManager
from ai_engine.feature_extractor import ForensicFeatureExtractor
from ai_engine.anomaly_detector import AnomalyDetector
from ai_engine.threat_scorer import ThreatScorer
from gui.components import build_risk_donut_chart, build_timeline_chart

def render_threats_view(db: DatabaseManager, case_id: str):
    """Renders AI Threat Intelligence, Threat Scoring & Evidence Prioritization View."""
    st.header("🧠 AI Threat Matrix & Evidence Prioritization")
    st.markdown("Automated anomaly detection (Isolation Forest) and hybrid ML threat scoring.")

    auth_df = db.execute_df("SELECT * FROM auth_events WHERE case_id = ?", (case_id,))
    browser_df = db.execute_df("SELECT * FROM browser_events WHERE case_id = ?", (case_id,))

    if auth_df.empty and browser_df.empty:
        st.info("No ingested evidence found for this case. Upload forensic artifacts in Ingestion view first.")
        return

    scorer = ThreatScorer()
    anomaly_detector = AnomalyDetector()

    # Score Auth Events
    auth_scored = []
    if not auth_df.empty:
        auth_features = ForensicFeatureExtractor.extract_auth_features(auth_df)
        preds, norm_anomaly_scores = anomaly_detector.fit_predict(auth_features)

        for idx, row in auth_df.iterrows():
            score, risk, rules = scorer.score_auth_event(row, norm_anomaly_scores[idx] if idx < len(norm_anomaly_scores) else 0.5)
            auth_scored.append({
                "id": row['id'],
                "timestamp": row['timestamp'],
                "artifact_type": "Auth Log",
                "username/domain": row['username'],
                "status/ip": f"{row['status']} ({row['ip_address']})",
                "raw_details": row['raw_entry'],
                "Threat Score": score,
                "Risk Level": risk,
                "Triggered Rules": ", ".join(rules) if rules else "Baseline Anomaly"
            })

    # Score Browser Events
    browser_scored = []
    if not browser_df.empty:
        for idx, row in browser_df.iterrows():
            score, risk, rules = scorer.score_browser_event(row)
            browser_scored.append({
                "id": row['id'],
                "timestamp": row['timestamp'],
                "artifact_type": "Browser History",
                "username/domain": row['domain'],
                "status/ip": row['url'],
                "raw_details": row['page_title'],
                "Threat Score": score,
                "Risk Level": risk,
                "Triggered Rules": ", ".join(rules) if rules else "Baseline Visit"
            })

    all_evidence = pd.DataFrame(auth_scored + browser_scored)

    if all_evidence.empty:
        st.info("No actionable evidence to calculate.")
        return

    # Threat Breakdown Statistics
    high_count = len(all_evidence[all_evidence['Risk Level'] == 'CRITICAL'])
    med_count = len(all_evidence[all_evidence['Risk Level'] == 'WARNING'])
    low_count = len(all_evidence[all_evidence['Risk Level'] == 'INFORMATIONAL'])

    col1, col2 = st.columns([1, 1])
    with col1:
        fig_donut = build_risk_donut_chart(high_count, med_count, low_count)
        st.plotly_chart(fig_donut, use_container_width=True)

    with col2:
        fig_hist = px.histogram(all_evidence, x="Threat Score", color="Risk Level", 
                                color_discrete_map={"CRITICAL": "#FF4B4B", "WARNING": "#FFAA00", "INFORMATIONAL": "#00ADB5"},
                                title="Threat Score Distribution (0-100)")
        st.plotly_chart(fig_hist, use_container_width=True)

    st.subheader("🚨 Prioritized Evidence List (Highest Risk First)")
    sorted_df = all_evidence.sort_values(by="Threat Score", ascending=False)
    st.dataframe(sorted_df, use_container_width=True)
