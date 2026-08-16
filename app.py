import streamlit as st
import pandas as pd
import os
import sys

# Page Setup
st.set_page_config(
    page_title="AI Cyber Triage Tool - DFIR Intelligence Platform",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Futuristic Cyberpunk Dark Theme Styling
st.markdown("""
    <style>
        .stApp {
            background-color: #0E1117;
            color: #F8FAFC;
        }
        .metric-card {
            background: linear-gradient(135deg, #1E222D 0%, #171B26 100%);
            border: 1px solid #2D3748;
            border-radius: 10px;
            padding: 16px;
            box-shadow: 0 4px 12px rgba(0,0,0,0.3);
            text-align: center;
        }
        .metric-value {
            font-size: 26px;
            font-weight: bold;
            color: #00F2FE;
        }
        .metric-label {
            font-size: 12px;
            color: #94A3B8;
            text-transform: uppercase;
            letter-spacing: 0.5px;
        }
        .w5-card {
            background-color: #171B26;
            border-left: 5px solid #00F2FE;
            padding: 14px;
            border-radius: 6px;
            margin-bottom: 12px;
        }
        .mitre-badge {
            background-color: #1E293B;
            border: 1px solid #00F2FE;
            color: #00F2FE;
            padding: 3px 8px;
            border-radius: 4px;
            font-size: 11px;
            font-weight: bold;
        }
        .chain-step {
            background-color: #1E222D;
            border: 1px solid #334155;
            padding: 8px 14px;
            border-radius: 6px;
            display: inline-block;
            margin: 4px;
            color: #F8FAFC;
            font-weight: bold;
        }
    </style>
""", unsafe_allow_html=True)

from auth.authenticator import Authenticator
from database.db_handler import DatabaseHandler
from upload import ArtifactUploader
from analytics.investigation_engine import InvestigationEngine
from visualizations.dashboard_plots import (
    plot_priority_donut,
    plot_mitre_attack_matrix,
    plot_unified_timeline,
    plot_category_timeline,
    plot_attack_type_distribution,
    map_to_12_categories,
    get_investigator_insights
)
from reporting.pdf_generator import PDFReportGenerator

# Initialize Core System
db = DatabaseHandler()
auth = Authenticator(db)

# 1. Require Investigator Authentication
if not auth.render_login_page():
    st.stop()

# 2. Render Sidebar Profile & Navigation
auth.render_user_profile_sidebar()

st.sidebar.title("🛡️ Cyber Triage Console")
nav_choice = st.sidebar.radio(
    "Select Navigation View:",
    [
        "📂 Artifact Ingestion",
        "📊 Threat Dashboard",
        "🕵️ 5W1H Investigation Summary",
        "🛡️ Threat Identification & MITRE ATT&CK",
        "🚨 Evidence Prioritization",
        "📅 Attack Timeline",
        "📑 Generate PDF Report"
    ]
)

# Extract Active Case DFIR State
dfir_results = st.session_state.get("dfir_results", {})
prioritized_df = st.session_state.get("prioritized_df", pd.DataFrame())
case_id = st.session_state.get("active_case_id", "NO_ACTIVE_CASE")
case_name = st.session_state.get("active_case_name", "N/A")
hashes = st.session_state.get("case_hashes", {"md5": "N/A", "sha256": "N/A"})

# Run default engine if results missing but data present
if not dfir_results and not prioritized_df.empty:
    engine = InvestigationEngine()
    dfir_results = engine.analyze_investigation(None, None)
    st.session_state["dfir_results"] = dfir_results

# --- PAGE 1: ARTIFACT INGESTION ---
if nav_choice == "📂 Artifact Ingestion":
    uploader = ArtifactUploader(db)
    uploader.render_upload_page()

# --- PAGE 2: THREAT DASHBOARD ---
elif nav_choice == "📊 Threat Dashboard":
    st.header("📊 Digital Forensics Threat Dashboard")
    st.caption(f"Active Case ID: **{case_id}** | Case Name: **{case_name}** | Status: **INVESTIGATION IN PROGRESS**")

    if not dfir_results:
        st.info("⚠️ No evidence uploaded. Please navigate to **📂 Artifact Ingestion** to load synthetic demo artifacts or custom files.")
    else:
        stats = dfir_results.get("priority_stats", {})
        t_score = dfir_results.get("overall_threat_score", 0.0)
        r_level = dfir_results.get("risk_level", "LOW")

        # Metric Cards Panel
        c1, c2, c3, c4, c5, c6 = st.columns(6)
        with c1:
            st.markdown(f"<div class='metric-card'><div class='metric-value'>{stats.get('TOTAL', 0)}</div><div class='metric-label'>Total Evidence</div></div>", unsafe_allow_html=True)
        with c2:
            st.markdown(f"<div class='metric-card'><div class='metric-value' style='color:#FF0055'>{t_score}</div><div class='metric-label'>Threat Score</div></div>", unsafe_allow_html=True)
        with c3:
            st.markdown(f"<div class='metric-card'><div class='metric-value' style='color:#FF3B30'>{stats.get('CRITICAL', 0)}</div><div class='metric-label'>🔴 Critical</div></div>", unsafe_allow_html=True)
        with c4:
            st.markdown(f"<div class='metric-card'><div class='metric-value' style='color:#FF9500'>{stats.get('HIGH', 0)}</div><div class='metric-label'>🟠 High</div></div>", unsafe_allow_html=True)
        with c5:
            st.markdown(f"<div class='metric-card'><div class='metric-value' style='color:#FFCC00'>{stats.get('MEDIUM', 0)}</div><div class='metric-label'>🟡 Medium</div></div>", unsafe_allow_html=True)
        with c6:
            st.markdown(f"<div class='metric-card'><div class='metric-value' style='color:#34C759'>{stats.get('LOW', 0)}</div><div class='metric-label'>🟢 Low</div></div>", unsafe_allow_html=True)

        st.write("")
        st.markdown("---")

        # Main Evidence Categorization Tabs
        st.subheader("📑 Main Digital Evidence Categorization")
        categories = dfir_results.get("main_digital_evidence", {})

        cat_tab1, cat_tab2, cat_tab3, cat_tab4, cat_tab5, cat_tab6 = st.tabs([
            "⭐ Main Evidence Summary",
            "🔑 Authentication",
            "🌐 Browser",
            "💻 Windows Events",
            "📡 Network",
            "🧠 Memory"
        ])

        def render_category_table(items):
            if not items:
                st.info("No evidence extracted in this category.")
                return
            df_cat = pd.DataFrame(items)
            st.dataframe(
                df_cat[["timestamp", "sub_category", "user", "summary", "threat_score", "priority"]],
                column_config={
                    "timestamp": "Timestamp",
                    "sub_category": "Sub-Category Indicator",
                    "user": "User / Entity",
                    "summary": "Evidence Summary Details",
                    "threat_score": st.column_config.NumberColumn("Score", format="%.1f"),
                    "priority": "Priority"
                },
                use_container_width=True,
                hide_index=True
            )

        with cat_tab1:
            render_category_table(categories.get("Main Digital Evidence", []))
        with cat_tab2:
            render_category_table(categories.get("Authentication Evidence", []))
        with cat_tab3:
            render_category_table(categories.get("Browser Evidence", []))
        with cat_tab4:
            render_category_table(categories.get("Windows Event Evidence", []))
        with cat_tab5:
            render_category_table(categories.get("Network Evidence", []))
        with cat_tab6:
            render_category_table(categories.get("Memory Evidence", []))

        st.markdown("---")

        # Row 2 Visual Charts
        r1, r2 = st.columns(2)
        with r1:
            st.plotly_chart(plot_priority_donut(stats), use_container_width=True)
        with r2:
            st.plotly_chart(plot_attack_type_distribution(prioritized_df), use_container_width=True)

# --- PAGE 3: 5W1H INVESTIGATION SUMMARY ---
elif nav_choice == "🕵️ 5W1H Investigation Summary":
    st.header("🕵️ 5W1H Forensic Investigation Summary")
    st.markdown("Standardized DFIR Investigation Framework (*Who, What, When, Where, Why, How*) automatically populating key findings.")

    if not dfir_results:
        st.info("⚠️ No active case results. Please upload evidence in **📂 Artifact Ingestion**.")
    else:
        w5 = dfir_results.get("summary_5w1h", {})

        col_w1, col_w2 = st.columns(2)
        with col_w1:
            st.markdown(f"""
                <div class='w5-card'>
                    <h4 style='color:#00F2FE;'>👤 WHO (Target Accounts & Entities)</h4>
                    <p><b>User Accounts:</b> {w5['WHO']['users']}</p>
                    <p><b>Host Device / Node:</b> {w5['WHO']['hostnames']}</p>
                    <p><b>Attacker Source IPs:</b> {w5['WHO']['src_ips']}</p>
                    <p><b>Target Gateway IP:</b> {w5['WHO']['dst_ips']}</p>
                </div>
            """, unsafe_allow_html=True)

            st.markdown(f"""
                <div class='w5-card'>
                    <h4 style='color:#00F2FE;'>📅 WHEN (Incident Timeline Milestones)</h4>
                    <p><b>First Event Timestamp:</b> {w5['WHEN']['first_event']}</p>
                    <p><b>Last Event Timestamp:</b> {w5['WHEN']['last_event']}</p>
                    <p><b>Total Incident Duration:</b> {w5['WHEN']['duration']}</p>
                </div>
            """, unsafe_allow_html=True)

            st.markdown(f"""
                <div class='w5-card'>
                    <h4 style='color:#00F2FE;'>🎯 WHY (Estimated Attacker Objective)</h4>
                    <p style='font-size: 16px; color:#FF9500; font-weight: bold;'>{w5['WHY']['objective']}</p>
                    <p style='color:#94A3B8; font-size:12px;'><i>{w5['WHY']['caveat']}</i></p>
                </div>
            """, unsafe_allow_html=True)

        with col_w2:
            st.markdown(f"""
                <div class='w5-card'>
                    <h4 style='color:#00F2FE;'>🔍 WHAT (Suspicious Findings & Activity)</h4>
                    <p>{w5['WHAT']['activity']}</p>
                    <p><b>Extracted Threats:</b> {w5['WHAT']['threats']}</p>
                    <p><b>Impacted Systems:</b> {w5['WHAT']['impacted_systems']}</p>
                </div>
            """, unsafe_allow_html=True)

            st.markdown(f"""
                <div class='w5-card'>
                    <h4 style='color:#00F2FE;'>🌐 WHERE (Geographic & Network Subnets)</h4>
                    <p><b>Source Environment:</b> {w5['WHERE']['src_country']}</p>
                    <p><b>Source IPs:</b> {w5['WHERE']['src_ips']}</p>
                    <p><b>Target System:</b> {w5['WHERE']['dst_target']}</p>
                    <p><b>Operating System / Browser:</b> {w5['WHERE']['os']}</p>
                </div>
            """, unsafe_allow_html=True)

        st.markdown("---")
        st.subheader("⚡ HOW (Complete Reconstructed Attack Chain)")
        chain_steps = w5['HOW']['attack_chain']
        chain_html = ""
        for i, step in enumerate(chain_steps):
            chain_html += f"<div class='chain-step'>{step}</div>"
            if i < len(chain_steps) - 1:
                chain_html += "<span style='color:#00F2FE; font-size:18px; font-weight:bold;'> ➔ </span>"
        st.markdown(chain_html, unsafe_allow_html=True)

# --- PAGE 4: THREAT IDENTIFICATION & MITRE ATT&CK ---
elif nav_choice == "🛡️ Threat Identification & MITRE ATT&CK":
    st.header("🛡️ Identified Cyber Threats & MITRE ATT&CK Mapping")
    st.markdown("Automatic threat classification mapping detected artifacts directly to standard MITRE ATT&CK Technique IDs.")

    if not dfir_results:
        st.info("⚠️ No case data available.")
    else:
        threats = dfir_results.get("threats_identified", [])

        st.plotly_chart(plot_mitre_attack_matrix(threats), use_container_width=True)

        st.subheader("📋 Threat Matrix Details")
        for t in threats:
            with st.expander(f"⚠️ {t['name']} — Confidence: {t['confidence']}% [{t['risk_level']}]"):
                st.write(f"- **MITRE ATT&CK Technique:** `{t['mitre_id']}` — {t['mitre_title']}")
                st.write(f"- **Supporting Evidence Artifacts:**")
                for ev in t['supporting_evidence']:
                    st.write(f"  • {ev}")
                st.info(f"💡 **Recommended Action Step:** {t['action_step']}")

# --- PAGE 5: EVIDENCE PRIORITIZATION ---
elif nav_choice == "🚨 Evidence Prioritization":
    st.header("🚨 Evidence Priority Queue")

    if prioritized_df.empty:
        st.info("⚠️ No evidence uploaded.")
    else:
        recs = dfir_results.get("recommendations", [])
        st.subheader("💡 Actionable Forensic Recommendations")
        for r in recs:
            st.markdown(r)

        st.markdown("---")

        col_f1, col_f2 = st.columns([1, 2])
        with col_f1:
            priority_filter = st.multiselect("Filter Priority Level:", ["CRITICAL", "HIGH", "MEDIUM", "LOW"], default=["CRITICAL", "HIGH", "MEDIUM", "LOW"])
        with col_f2:
            search_query = st.text_input("🔍 Search Evidence Summary / Details:", "")

        filtered_df = prioritized_df[prioritized_df["priority"].isin(priority_filter)]
        if search_query:
            filtered_df = filtered_df[
                filtered_df["summary"].str.contains(search_query, case=False, na=False) |
                filtered_df["details"].str.contains(search_query, case=False, na=False)
            ]

        st.subheader(f"📋 Prioritized Evidence Items ({len(filtered_df)} matches)")
        st.dataframe(
            filtered_df[["domain_category", "sub_category", "timestamp", "user", "summary", "threat_score", "priority"]],
            column_config={
                "domain_category": "Domain Category",
                "sub_category": "Sub-Category Indicator",
                "timestamp": "Timestamp",
                "user": "User / Entity",
                "summary": "Evidence Summary",
                "threat_score": st.column_config.NumberColumn("Threat Score", format="%.1f"),
                "priority": "Priority Queue"
            },
            use_container_width=True,
            hide_index=True
        )

# --- PAGE 6: ATTACK TIMELINE ---
elif nav_choice == "📅 Attack Timeline":
    st.header("📅 Reconstructed Forensic Event Timeline (Threat Score vs Time)")
    st.caption("Multi-domain forensic timeline analysis structured by event categories, threat severity, and investigator insights.")

    if prioritized_df.empty and not dfir_results:
        st.info("⚠️ No case data available. Please upload evidence in **📂 Artifact Ingestion** or generate synthetic demo artifacts.")
    else:
        # Prepare evidence dataframe with 12 standardized event categories
        df_timeline = prioritized_df.copy() if not prioritized_df.empty else pd.DataFrame(dfir_results.get("timeline_flow", []))

        if not df_timeline.empty:
            # Ensure required columns exist
            if "event_category" not in df_timeline.columns:
                df_timeline["event_category"] = df_timeline.apply(lambda r: map_to_12_categories(r), axis=1)
            if "event_name" not in df_timeline.columns:
                df_timeline["event_name"] = df_timeline["sub_category"] if "sub_category" in df_timeline.columns else df_timeline.get("event", "Event")
            if "source_ip" not in df_timeline.columns:
                df_timeline["source_ip"] = "127.0.0.1"
            if "user" not in df_timeline.columns:
                df_timeline["user"] = "SYSTEM"

            # -------------------------------------------------------------
            # SUMMARY CARDS (Top Panel)
            # -------------------------------------------------------------
            total_ev = len(df_timeline)
            crit_ev = len(df_timeline[df_timeline["priority"] == "CRITICAL"])
            high_ev = len(df_timeline[df_timeline["priority"] == "HIGH"])
            med_ev = len(df_timeline[df_timeline["priority"] == "MEDIUM"])
            low_ev = len(df_timeline[df_timeline["priority"] == "LOW"])
            max_threat = round(df_timeline["threat_score"].max(), 1) if "threat_score" in df_timeline.columns else 0.0

            sc1, sc2, sc3, sc4, sc5, sc6 = st.columns(6)
            with sc1:
                st.markdown(f"<div class='metric-card'><div class='metric-value'>{total_ev}</div><div class='metric-label'>Total Events</div></div>", unsafe_allow_html=True)
            with sc2:
                st.markdown(f"<div class='metric-card'><div class='metric-value' style='color:#FF3B30'>{crit_ev}</div><div class='metric-label'>🔴 Critical</div></div>", unsafe_allow_html=True)
            with sc3:
                st.markdown(f"<div class='metric-card'><div class='metric-value' style='color:#FF9500'>{high_ev}</div><div class='metric-label'>🟠 High</div></div>", unsafe_allow_html=True)
            with sc4:
                st.markdown(f"<div class='metric-card'><div class='metric-value' style='color:#FFCC00'>{med_ev}</div><div class='metric-label'>🟡 Medium</div></div>", unsafe_allow_html=True)
            with sc5:
                st.markdown(f"<div class='metric-card'><div class='metric-value' style='color:#34C759'>{low_ev}</div><div class='metric-label'>🟢 Low</div></div>", unsafe_allow_html=True)
            with sc6:
                st.markdown(f"<div class='metric-card'><div class='metric-value' style='color:#00F2FE'>{max_threat}</div><div class='metric-label'>Highest Score</div></div>", unsafe_allow_html=True)

            st.write("")
            st.markdown("---")

            # -------------------------------------------------------------
            # UNIFIED ATTACK CHAIN PROGRESSION LINE CHART
            # -------------------------------------------------------------
            st.subheader("📈 Chronological Attack Chain Progression")
            st.plotly_chart(plot_unified_timeline(df_timeline), use_container_width=True)

            st.markdown("---")

            # -------------------------------------------------------------
            # INTERACTIVE FILTERS WITHIN PAGE
            # -------------------------------------------------------------
            st.subheader("🔍 Timeline Interactive Filters")
            f_col1, f_col2, f_col3, f_col4 = st.columns(4)

            all_cats = list(df_timeline["event_category"].unique())
            all_ips = list(df_timeline["source_ip"].unique())
            all_users = list(df_timeline["user"].unique())

            with f_col1:
                selected_cats = st.multiselect("Event Categories:", all_cats, default=all_cats)
            with f_col2:
                selected_severities = st.multiselect("Severity Level:", ["CRITICAL", "HIGH", "MEDIUM", "LOW"], default=["CRITICAL", "HIGH", "MEDIUM", "LOW"])
            with f_col3:
                selected_ips = st.multiselect("Source IP:", all_ips, default=all_ips)
            with f_col4:
                selected_users = st.multiselect("Username:", all_users, default=all_users)

            # Apply filters
            df_filtered = df_timeline[
                (df_timeline["event_category"].isin(selected_cats)) &
                (df_timeline["priority"].isin(selected_severities)) &
                (df_timeline["source_ip"].isin(selected_ips)) &
                (df_timeline["user"].isin(selected_users))
            ]

            st.markdown("---")

            # -------------------------------------------------------------
            # SEPARATE GRAPHS PER EVENT CATEGORY (2 CARDS PER ROW GRID)
            # -------------------------------------------------------------
            st.subheader(f"📊 Categorized Timeline Analysis ({len(selected_cats)} Event Categories)")

            active_categories = [cat for cat in selected_cats if not df_filtered[df_filtered["event_category"] == cat].empty]

            if not active_categories:
                st.warning("No timeline events match the current filter selection.")
            else:
                for idx in range(0, len(active_categories), 2):
                    row_cats = active_categories[idx:idx+2]
                    cols = st.columns(len(row_cats))

                    for col, cat_name in zip(cols, row_cats):
                        df_cat = df_filtered[df_filtered["event_category"] == cat_name]
                        insight_info = get_investigator_insights(cat_name)

                        with col:
                            st.markdown(f"""
                                <div style='background-color: #171B26; border: 1px solid #2D3748; border-radius: 8px; padding: 15px; margin-bottom: 20px;'>
                                    <h4 style='color: #00F2FE; margin-bottom: 5px;'>📌 {cat_name} ({len(df_cat)} Events)</h4>
                            """, unsafe_allow_html=True)

                            # Plotly Scatter Graph for Category
                            fig_cat = plot_category_timeline(df_cat, cat_name)
                            st.plotly_chart(fig_cat, use_container_width=True)

                            # Small Evidence Table below chart
                            st.markdown("<h5 style='color:#F8FAFC; margin-top:10px;'>📋 Category Evidence Table</h5>", unsafe_allow_html=True)
                            
                            df_table = df_cat.copy()
                            df_table["recommendation"] = insight_info["action"]

                            st.dataframe(
                                df_table[["timestamp", "event_name", "source_ip", "threat_score", "priority", "recommendation"]],
                                column_config={
                                    "timestamp": "Timestamp",
                                    "event_name": "Event Name",
                                    "source_ip": "Source",
                                    "threat_score": st.column_config.NumberColumn("Score", format="%.1f"),
                                    "priority": "Severity",
                                    "recommendation": "Recommendation"
                                },
                                use_container_width=True,
                                hide_index=True
                            )

                            # Investigator Insights Box
                            top_priority = df_cat["priority"].iloc[0] if not df_cat.empty else "LOW"
                            p_color = {"CRITICAL": "#FF3B30", "HIGH": "#FF9500", "MEDIUM": "#FFCC00", "LOW": "#34C759"}.get(top_priority, "#34C759")

                            st.markdown(f"""
                                <div style='background-color: #0E1117; border-left: 4px solid {p_color}; padding: 12px; border-radius: 6px; margin-top: 10px;'>
                                    <h5 style='color: #00F2FE; margin-bottom: 8px;'>🕵️ Investigator Insights</h5>
                                    <p style='font-size: 13px; margin-bottom: 4px;'><b>📌 What Happened:</b> {insight_info['what']}</p>
                                    <p style='font-size: 13px; margin-bottom: 4px;'><b>⚠️ Why It Is Suspicious:</b> {insight_info['why']}</p>
                                    <p style='font-size: 13px; margin-bottom: 4px;'><b>🎯 Attack Technique:</b> <span style='color:#00F2FE;'>{insight_info['technique']}</span></p>
                                    <p style='font-size: 13px; margin-bottom: 4px;'><b>🛠️ Action:</b> {insight_info['action']}</p>
                                    <p style='font-size: 13px; margin-bottom: 0px;'><b>🔴 Priority:</b> <span style='color:{p_color}; font-weight:bold;'>{top_priority}</span></p>
                                </div>
                                </div>
                            """, unsafe_allow_html=True)

# --- PAGE 7: GENERATE PDF REPORT ---
elif nav_choice == "📑 Generate PDF Report":
    st.header("📑 Export Investigation-Focused Forensic PDF Report")
    st.markdown("Generate an official 11-section Digital Forensics report including 5W1H Summary, MITRE ATT&CK Threat Matrix, Categorized Evidence, and Raw Logs Annex.")

    if not dfir_results:
        st.warning("⚠️ Cannot generate report: No case data has been ingested.")
    else:
        st.write(f"- **Case ID:** `{case_id}`")
        st.write(f"- **Case Name:** `{case_name}`")
        st.write(f"- **Investigator:** `{st.session_state.get('username')}`")
        st.write(f"- **MD5 Checksum:** `{hashes.get('md5')}`")
        st.write(f"- **SHA-256 Checksum:** `{hashes.get('sha256')}`")

        if st.button("📄 Generate & Download Investigation PDF Report", type="primary", use_container_width=True):
            with st.spinner("Building ReportLab PDF Document..."):
                pdf_gen = PDFReportGenerator()
                case_info = {
                    "case_id": case_id,
                    "case_name": case_name,
                    "investigator": st.session_state.get("username"),
                    "md5": hashes.get("md5"),
                    "sha256": hashes.get("sha256")
                }
                pdf_path = pdf_gen.generate_report(case_info, dfir_results)

                with open(pdf_path, "rb") as f:
                    pdf_bytes = f.read()

                st.download_button(
                    label="⬇️ Click Here to Download Full Forensic PDF Report",
                    data=pdf_bytes,
                    file_name=f"Forensic_Investigation_Report_{case_id}.pdf",
                    mime="application/pdf",
                    use_container_width=True
                )
