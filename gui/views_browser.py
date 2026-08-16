import streamlit as st
import pandas as pd
import plotly.express as px
from database.db_manager import DatabaseManager
from config import SUSPICIOUS_KEYWORDS

def render_browser_view(db: DatabaseManager, case_id: str):
    """Renders browser history forensic analysis dashboard."""
    st.header("🌐 Browser History Forensics")
    st.markdown("Analysis of visited URLs, domain frequencies, search queries, and flagged keywords.")

    df = db.execute_df("SELECT * FROM browser_events WHERE case_id = ? ORDER BY timestamp DESC", (case_id,))

    if df.empty:
        st.info("No browser history entries ingested for this case yet. Upload Chrome/Firefox history files in Evidence Ingestion.")
        return

    st.subheader("1. Ingested Browser Activity Log")
    st.dataframe(df, use_container_width=True)

    col1, col2 = st.columns(2)
    with col1:
        st.subheader("Top Visited Domains")
        domain_counts = df['domain'].value_counts().reset_index()
        domain_counts.columns = ['domain', 'count']
        fig_domain = px.bar(domain_counts.head(10), x='count', y='domain', orientation='h', title="Top Visited Web Domains", color='count', color_continuous_scale='Blues')
        st.plotly_chart(fig_domain, use_container_width=True)

    with col2:
        st.subheader("Flagged Suspicious Keywords")
        flagged_entries = []
        for _, row in df.iterrows():
            text = f"{row.get('url', '')} {row.get('page_title', '')} {row.get('search_query', '')}".lower()
            matched = [kw for kw in SUSPICIOUS_KEYWORDS if kw in text]
            if matched:
                flagged_entries.append({
                    "timestamp": row['timestamp'],
                    "domain": row['domain'],
                    "search_query": row['search_query'],
                    "matched_keywords": ", ".join(matched)
                })
        
        if flagged_entries:
            flagged_df = pd.DataFrame(flagged_entries)
            st.warning(f"Found **{len(flagged_df)}** visits matching suspicious SOC keywords!")
            st.dataframe(flagged_df, use_container_width=True)
        else:
            st.success("No suspicious darkweb/exploit keywords detected in browser history.")
