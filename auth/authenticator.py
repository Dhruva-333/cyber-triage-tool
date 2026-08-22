import hashlib
import re
import streamlit as st
import os
import sys

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from database.db_handler import DatabaseHandler

class Authenticator:
    """Manages secure investigator authentication, user registration, role-based access control, and Streamlit session state."""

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
        if "auth_mode" not in st.session_state:
            st.session_state["auth_mode"] = "login"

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

    def register_user(self, full_name, username, email, password, confirm_password):
        """Validates and registers a new forensic investigator user."""
        full_name = full_name.strip()
        username = username.strip()
        email = email.strip()

        if not full_name or not username or not email or not password or not confirm_password:
            return False, "Please fill in all required fields."

        email_regex = r"^[\w\.-]+@[\w\.-]+\.\w+$"
        if not re.match(email_regex, email):
            return False, "Please enter a valid email address (e.g. investigator@agency.org)."

        if password != confirm_password:
            return False, "Password and Confirm Password do not match."

        existing_user = self.db.get_user(username)
        if not existing_user.empty:
            return False, f"Username '{username}' is already taken. Please choose a different username."

        password_hash = self._hash_password(password)
        self.db.create_user(
            username=username,
            password_hash=password_hash,
            full_name=full_name,
            role="Investigator"
        )
        return True, "Registration successful. You can now login."

    def render_login_page(self):
        """Renders futuristic dark-theme Login & Registration Screen in Streamlit."""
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

            # Display registration success message if present
            if "reg_success_msg" in st.session_state and st.session_state["reg_success_msg"]:
                st.success(st.session_state.pop("reg_success_msg"))

            if st.session_state.get("auth_mode") == "register":
                # --- REGISTRATION FORM ---
                with st.form("register_form"):
                    st.subheader("📝 New User Registration")
                    full_name = st.text_input("Full Name", placeholder="e.g. Jane Doe")
                    username = st.text_input("Username", placeholder="e.g. jdoe")
                    email = st.text_input("Email Address", placeholder="e.g. jdoe@forensics.org")
                    password = st.text_input("Password", type="password", placeholder="••••••••")
                    confirm_password = st.text_input("Confirm Password", type="password", placeholder="••••••••")
                    
                    submitted = st.form_submit_button("Create Account", use_container_width=True, type="primary")

                    if submitted:
                        success, message = self.register_user(full_name, username, email, password, confirm_password)
                        if success:
                            st.session_state["reg_success_msg"] = message
                            st.session_state["auth_mode"] = "login"
                            st.rerun()
                        else:
                            st.error(message)

                st.write("")
                if st.button("⬅️ Back to Login", use_container_width=True):
                    st.session_state["auth_mode"] = "login"
                    st.rerun()

            else:
                # --- LOGIN FORM ---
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

                # --- NEW USER / REGISTER SECTION BELOW LOGIN BUTTON ---
                st.markdown("<div style='text-align: center; margin-top: 15px; margin-bottom: 5px; color: #94A3B8; font-size: 14px;'>New User?</div>", unsafe_allow_html=True)
                if st.button("✨ Register Here", use_container_width=True):
                    st.session_state["auth_mode"] = "register"
                    st.rerun()

                st.write("")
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
                st.session_state["auth_mode"] = "login"
                st.rerun()
