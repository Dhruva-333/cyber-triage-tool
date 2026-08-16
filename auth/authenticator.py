import hashlib
import streamlit as st
import os
import sys

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from database.db_handler import DatabaseHandler

class Authenticator:
    """Manages secure investigator authentication, role-based access control, and Streamlit session state."""

    def __init__(self, db_handler=None):
        self.db = db_handler if db_handler else DatabaseHandler()
        self._ensure_default_users()

    def _hash_password(self, password):
        return hashlib.sha256(password.encode('utf-8')).hexdigest()

    def _ensure_default_users(self):
        """Creates default forensic accounts if none exist in SQLite."""
        default_admin = self.db.get_user("admin")
        if default_admin.empty:
            self.db.create_user(
                username="admin",
                password_hash=self._hash_password("admin123"),
                full_name="Lead Forensic Examiner",
                role="Lead Investigator"
            )
            self.db.create_user(
                username="analyst",
                password_hash=self._hash_password("analyst123"),
                full_name="DFIR Analyst",
                role="Incident Responder"
            )

    def init_session_state(self):
        """Initializes default Streamlit session state keys."""
        if "authenticated" not in st.session_state:
            st.session_state["authenticated"] = False
        if "username" not in st.session_state:
            st.session_state["username"] = ""
        if "full_name" not in st.session_state:
            st.session_state["full_name"] = ""
        if "user_role" not in st.session_state:
            st.session_state["user_role"] = ""

    def verify_login(self, username, password):
        user_df = self.db.get_user(username)
        if user_df.empty:
            self.db.log_login_attempt(username, "FAILED_INVALID_USER")
            return False, "Invalid username or password"

        stored_hash = user_df.iloc[0]["password_hash"]
        if self._hash_password(password) == stored_hash:
            st.session_state["authenticated"] = True
            st.session_state["username"] = username
            st.session_state["full_name"] = user_df.iloc[0]["full_name"]
            st.session_state["user_role"] = user_df.iloc[0]["role"]
            self.db.log_login_attempt(username, "SUCCESS")
            return True, "Login successful"
        else:
            self.db.log_login_attempt(username, "FAILED_WRONG_PASSWORD")
            return False, "Invalid username or password"

    def render_login_page(self):
        """Renders futuristic dark-theme Login Screen in Streamlit."""
        self.init_session_state()

        if st.session_state["authenticated"]:
            return True

        col1, col2, col3 = st.columns([1, 2, 1])
        with col2:
            st.markdown("""
                <div style='background-color: #1E222D; padding: 25px; border-radius: 12px; border: 1px solid #00F2FE; box-shadow: 0 0 15px rgba(0,242,254,0.2); text-align: center;'>
                    <h2 style='color: #00F2FE; margin-bottom: 5px;'>🛡️ CYBER TRIAGE TOOL</h2>
                    <p style='color: #94A3B8; font-size: 14px;'>Digital Forensics & Incident Response Platform</p>
                </div>
            """, unsafe_allow_html=True)
            st.write("")

            with st.form("login_form"):
                st.subheader("🔐 Investigator Login")
                username = st.text_input("Username", placeholder="e.g. admin or analyst")
                password = st.text_input("Password", type="password", placeholder="••••••••")
                submitted = st.form_submit_button("Authenticate System Access", use_container_width=True)

                if submitted:
                    if not username or not password:
                        st.error("Please provide both username and password.")
                    else:
                        success, message = self.verify_login(username, password)
                        if success:
                            st.success(f"Welcome back, {st.session_state['full_name']}!")
                            st.rerun()
                        else:
                            st.error(message)

            st.info("💡 **User Credentials**:\n- Username: `admin` | Password: `admin123`\n- Username: `analyst` | Password: `analyst123`")

        return False

    def render_user_profile_sidebar(self):
        """Renders logged-in investigator badge & logout button in Streamlit sidebar."""
        if st.session_state.get("authenticated"):
            st.sidebar.markdown(f"""
                <div style='background-color: #1E222D; padding: 12px; border-radius: 8px; border-left: 4px solid #00F2FE; margin-bottom: 15px;'>
                    <div style='color: #F8FAFC; font-weight: bold; font-size: 14px;'>👤 {st.session_state["full_name"]}</div>
                    <div style='color: #00F2FE; font-size: 12px;'>Role: {st.session_state["user_role"]}</div>
                </div>
            """, unsafe_allow_html=True)
            if st.sidebar.button("🚪 Logout Session", use_container_width=True):
                st.session_state["authenticated"] = False
                st.session_state["username"] = ""
                st.session_state["full_name"] = ""
                st.session_state["user_role"] = ""
                st.rerun()
