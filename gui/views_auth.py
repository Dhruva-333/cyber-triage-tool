import streamlit as st
import pandas as pd
import plotly.express as px
from database.db_manager import DatabaseManager

def render_auth_view(db: DatabaseManager, case_id: str):
    """Renders authentication log analysis dashboard."""
    st.header("🔐 Authentication Logs Analysis")
    st.markdown("Detailed breakdown of SSH, Sudo, and Windows Event logins.")

    df = db.execute_df("SELECT * FROM auth_events WHERE case_id = ? ORDER BY timestamp DESC", (case_id,))

    if df.empty:
        st.info("No authentication log entries ingested for this case yet. Please upload log files in Evidence Ingestion.")
        return

    st.subheader("1. Ingested Authentication Records")
    st.dataframe(df, use_container_width=True)

    col1, col2 = st.columns(2)
    with col1:
        st.subheader("Top IP Origin Attacks")
        ip_counts = df['ip_address'].value_counts().reset_index()
        ip_counts.columns = ['ip_address', 'count']
        fig_ip = px.bar(ip_counts.head(10), x='count', y='ip_address', orientation='h', title="Top 10 Origin IP Addresses", color='count', color_continuous_scale='Reds')
        st.plotly_chart(fig_ip, use_container_width=True)

    with col2:
        st.subheader("Login Status Breakdown")
        status_counts = df['status'].value_counts().reset_index()
        status_counts.columns = ['status', 'count']
        fig_status = px.pie(status_counts, names='status', values='count', title="Success vs Failure Ratio", color_discrete_sequence=['#FF4B4B', '#00ADB5'])
        st.plotly_chart(fig_status, use_container_width=True)
