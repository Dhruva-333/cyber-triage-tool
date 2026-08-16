import streamlit as st
import plotly.express as px
import plotly.graph_objects as go
import pandas as pd
from typing import Dict, Any, List

def render_kpi_cards(total_evidence: int, high_risk: int, med_risk: int, low_risk: int, avg_threat_score: float):
    """Renders sleek SOC top metric KPI cards."""
    c1, c2, c3, c4, c5 = st.columns(5)
    
    with c1:
        st.metric(label="📁 Total Evidence Items", value=f"{total_evidence:,}")
    with c2:
        st.metric(label="🚨 Critical / High Risk", value=f"{high_risk:,}", delta=f"{high_risk}" if high_risk > 0 else "0", delta_color="inverse")
    with c3:
        st.metric(label="⚠️ Medium Risk (Warning)", value=f"{med_risk:,}")
    with c4:
        st.metric(label="ℹ️ Low Risk (Info)", value=f"{low_risk:,}")
    with c5:
        st.metric(label="📊 Avg Threat Score", value=f"{avg_threat_score:.1f} / 100")

def render_key_digital_evidence_section(key_evidence: List[Dict[str, Any]]):
    """FEATURE 1 & 2: Renders Key Digital Evidence cards sorted by priority."""
    st.subheader("🔑 Key Digital Evidence")
    st.markdown("Automated extraction of high-priority digital evidence prior to detailed log investigation.")

    if not key_evidence:
        st.info("No critical key evidence extracted for this case yet.")
        return

    for ev in key_evidence:
        priority = ev.get('priority', 'Low')
        badge = ev.get('badge', '🔵 Low')
        bg_color = "#3A1C24" if priority == "Critical" else ("#3A2C1C" if priority == "High" else "#1C2F3A")
        border_color = "#FF2E93" if priority == "Critical" else ("#FF4B4B" if priority == "High" else "#00ADB5")

        st.markdown(f"""
            <div style="background-color: {bg_color}; border-left: 5px solid {border_color}; padding: 12px 18px; margin-bottom: 12px; border-radius: 6px;">
                <div style="display: flex; justify-content: space-between; align-items: center;">
                    <h4 style="margin: 0; color: #EEEEEE;">{badge} | {ev.get('evidence_name')}</h4>
                    <span style="font-size: 0.85em; color: #AAAAAA;">Source: {ev.get('source_artifact')} ({ev.get('timestamp')})</span>
                </div>
                <p style="margin: 6px 0 0 0; color: #DDDDDD;">{ev.get('details')}</p>
            </div>
        """, unsafe_allow_html=True)

def render_threat_identification_section(threats: List[Dict[str, Any]]):
    """FEATURE 3: Renders Threat Identification section with confidence scores & recommendations."""
    st.subheader("🎯 Threat Identification & Attack Mapping")
    st.markdown("AI threat classification based on MITRE ATT&CK techniques.")

    if not threats:
        st.info("No specific attack threats identified yet.")
        return

    cols = st.columns(len(threats) if len(threats) <= 3 else 3)
    for idx, threat in enumerate(threats):
        col = cols[idx % 3]
        with col:
            st.markdown(f"""
                <div style="background: #222831; border: 1px solid #393E46; padding: 15px; border-radius: 8px; margin-bottom: 10px;">
                    <h4 style="color: #00ADB5; margin-top: 0;">{threat['threat_name']}</h4>
                    <p><b>Confidence:</b> <span style="color: #FF4B4B;">{threat['confidence_score']}%</span></p>
                    <p style="font-size: 0.9em; color: #CCCCCC;"><b>Evidence:</b> {threat['supporting_evidence']}</p>
                    <p style="font-size: 0.85em; color: #FFAA00;"><b>Action:</b> {threat['recommended_action']}</p>
                </div>
            """, unsafe_allow_html=True)

def render_visual_attack_timeline(events: List[str]):
    """FEATURE 4: Visual step-by-step Attack Timeline flowchart."""
    st.subheader("⏱️ Step-by-Step Investigation Timeline")
    if not events:
        events = [
            "09:15 Login Attempt",
            "09:18 Failed Login",
            "09:20 Successful Login",
            "09:22 PowerShell Executed",
            "09:23 Malware Downloaded",
            "09:24 Defender Disabled",
            "09:30 Data Exfiltration"
        ]
    
    timeline_html = "<div style='display: flex; flex-direction: column; align-items: center; margin: 15px 0;'>"
    for idx, event in enumerate(events):
        timeline_html += f"""
            <div style='background: #393E46; color: #EEEEEE; padding: 10px 20px; border-radius: 6px; font-weight: bold; border-left: 4px solid #00ADB5; width: 80%; text-align: center;'>
                {event}
            </div>
        """
        if idx < len(events) - 1:
            timeline_html += "<div style='font-size: 20px; color: #00ADB5; margin: 4px 0;'>↓</div>"
    timeline_html += "</div>"
    st.markdown(timeline_html, unsafe_allow_html=True)

def render_5w1h_section(summary: Dict[str, Any]):
    """FEATURE 5: Renders 5W1H Investigation Framework cards."""
    st.subheader("🧩 5W1H Investigation Summary")
    st.markdown("Structured forensic breakdown answering Who, What, When, Where, Why, and How.")

    c1, c2 = st.columns(2)
    with c1:
        st.markdown(f"""
            <div style="background: #222831; padding: 15px; border-radius: 8px; margin-bottom: 10px; border-left: 4px solid #00ADB5;">
                <h4 style="color: #00ADB5; margin-top:0;">👤 WHO (Identified Entities)</h4>
                <p><b>User:</b> {summary['WHO']['User']}</p>
                <p><b>Device:</b> {summary['WHO']['Device']}</p>
                <p><b>Account:</b> {summary['WHO']['Account']}</p>
                <p><b>Source IP:</b> {summary['WHO']['Source IP']}</p>
            </div>
        """, unsafe_allow_html=True)

        st.markdown(f"""
            <div style="background: #222831; padding: 15px; border-radius: 8px; margin-bottom: 10px; border-left: 4px solid #FF4B4B;">
                <h4 style="color: #FF4B4B; margin-top:0;">📋 WHAT (Event Summary)</h4>
                <p><b>Summary:</b> {summary['WHAT']['Summary']}</p>
                <p><b>Suspicious Activities:</b> {summary['WHAT']['Suspicious Activities']}</p>
                <p><b>Evidence Count:</b> {summary['WHAT']['Evidence Found']}</p>
            </div>
        """, unsafe_allow_html=True)

    with c2:
        st.markdown(f"""
            <div style="background: #222831; padding: 15px; border-radius: 8px; margin-bottom: 10px; border-left: 4px solid #FFAA00;">
                <h4 style="color: #FFAA00; margin-top:0;">🕒 WHEN & 📍 WHERE</h4>
                <p><b>Attack Duration:</b> {summary['WHEN']['Attack Duration']}</p>
                <p><b>Timeframe:</b> {summary['WHEN']['First Event']} → {summary['WHEN']['Last Event']}</p>
                <p><b>Location / Source:</b> {summary['WHERE']['Source Country']} ({summary['WHERE']['Source IP']})</p>
                <p><b>Target:</b> {summary['WHERE']['Target Device']}</p>
            </div>
        """, unsafe_allow_html=True)

        st.markdown(f"""
            <div style="background: #222831; padding: 15px; border-radius: 8px; margin-bottom: 10px; border-left: 4px solid #FF2E93;">
                <h4 style="color: #FF2E93; margin-top:0;">🎯 WHY (Attacker Objective)</h4>
                <p><b>Objective:</b> {summary['WHY']['Attacker Objective']}</p>
                <p><b>Motivation:</b> {summary['WHY']['Estimated Motivation']}</p>
            </div>
        """, unsafe_allow_html=True)

def build_risk_donut_chart(high: int, med: int, low: int):
    """Builds interactive Plotly donut chart for risk level breakdown."""
    labels = ['High/Critical Risk', 'Medium Risk (Warning)', 'Low Risk (Informational)']
    values = [high, med, low]
    colors = ['#FF4B4B', '#FFAA00', '#00ADB5']

    fig = go.Figure(data=[go.Pie(
        labels=labels, 
        values=values, 
        hole=.4,
        marker=dict(colors=colors),
        textinfo='label+percent+value',
        insidetextorientation='radial'
    )])
    fig.update_layout(
        title="Evidence Risk Classification Breakdown",
        paper_bgcolor='rgba(0,0,0,0)',
        plot_bgcolor='rgba(0,0,0,0)',
        font=dict(color='#EEEEEE'),
        margin=dict(t=40, b=10, l=10, r=10),
        legend=dict(orientation="h", y=-0.1)
    )
    return fig

def build_timeline_chart(timeline_df: pd.DataFrame):
    """Builds interactive timeline chart of forensic events."""
    if timeline_df.empty:
        fig = go.Figure()
        fig.update_layout(title="No Timeline Data Available")
        return fig

    timeline_df['dt'] = pd.to_datetime(timeline_df['timestamp'], errors='coerce')
    timeline_df = timeline_df.dropna(subset=['dt']).sort_values('dt')

    fig = px.histogram(
        timeline_df, 
        x="dt", 
        color="Risk Level" if "Risk Level" in timeline_df.columns else "event_type",
        color_discrete_map={"CRITICAL": "#FF2E93", "WARNING": "#FFAA00", "INFORMATIONAL": "#00ADB5"},
        nbins=30,
        title="Forensic Activity Timeline (Events over Time)"
    )
    fig.update_layout(
        paper_bgcolor='rgba(0,0,0,0)',
        plot_bgcolor='rgba(0,0,0,0)',
        font=dict(color='#EEEEEE'),
        xaxis_title="Time",
        yaxis_title="Event Count"
    )
    return fig
