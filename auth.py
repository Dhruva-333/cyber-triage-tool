import hashlib
import sqlite3
import streamlit as st
from typing import Optional, Dict, Any
from database.db_manager import DatabaseManager

class AuthManager:
    """Manages forensic investigator authentication and session control."""

    def __init__(self, db_manager: DatabaseManager):
        self.db = db_manager
        self.seed_default_users()

    @staticmethod
    def hash_password(password: str) -> str:
        """Computes SHA-256 hash of password."""
        return hashlib.sha256(password.encode('utf-8')).hexdigest()

    def seed_default_users(self):
        """Seeds initial default investigator account if database is empty."""
        rows = self.db.execute_query("SELECT COUNT(*) as count FROM investigators")
        if rows and rows[0]['count'] == 0:
            default_user = "admin"
            default_pass = self.hash_password("admin123")
            with self.db.get_connection() as conn:
                conn.execute(
                    "INSERT INTO investigators (username, password_hash, full_name, badge_id, role) VALUES (?, ?, ?, ?, ?)",
                    (default_user, default_pass, "Lead Forensic Investigator", "INV-001", "Lead Analyst")
                )
                conn.commit()

    def authenticate(self, username: str, password: str) -> Optional[Dict[str, Any]]:
        """Verifies investigator credentials."""
        pass_hash = self.hash_password(password)
        query = "SELECT * FROM investigators WHERE username = ? AND password_hash = ?"
        rows = self.db.execute_query(query, (username, pass_hash))
        if rows:
            user_data = dict(rows[0])
            del user_data['password_hash']
            return user_data
        return None

def check_authentication():
    """Streamlit session state authentication guard."""
    if "authenticated" not in st.session_state:
        st.session_state.authenticated = False
        st.session_state.user = None

def login_ui(auth_mgr: AuthManager) -> bool:
    """Renders sleek dark-themed login interface."""
    check_authentication()
    
    if st.session_state.authenticated:
        return True

    st.markdown("""
        <div style="text-align: center; padding: 20px;">
            <h1 style="color: #00ADB5;">🛡️ Cyber Sentinel Triage</h1>
            <p style="color: #EEEEEE;">Digital Forensics & AI Threat Intelligence Platform</p>
        </div>
    """, unsafe_allow_html=True)

    col1, col2, col3 = st.columns([1, 2, 1])
    with col2:
        st.subheader("🔑 Investigator Authentication")
        with st.form("login_form"):
            username = st.text_input("Username", value="admin")
            password = st.text_input("Password", type="password", value="admin123")
            submit = st.form_submit_button("Access Cyber Triage Console", use_container_width=True)

            if submit:
                user = auth_mgr.authenticate(username, password)
                if user:
                    st.session_state.authenticated = True
                    st.session_state.user = user
                    st.success(f"Welcome, {user['full_name']} ({user['badge_id']})")
                    st.rerun()
                else:
                    st.error("Invalid credentials. Please check username and password.")

    return st.session_state.authenticated
