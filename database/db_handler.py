import sqlite3
import pandas as pd
import os
import sys

# Ensure parent directory is in path for config import
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from config import DB_PATH

class DatabaseHandler:
    def __init__(self, db_path=DB_PATH):
        self.db_path = db_path
        self._init_db()

    def get_connection(self):
        return sqlite3.connect(self.db_path)

    def _init_db(self):
        """Initializes SQLite schema for cases, auth logs, browser artifacts, and summaries."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            
            # Cases Table
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS cases (
                case_id TEXT PRIMARY KEY,
                case_name TEXT NOT NULL,
                investigator TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                md5_hash TEXT,
                sha256_hash TEXT
            )
            """)

            # Users Table for Authentication
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS users (
                username TEXT PRIMARY KEY,
                password_hash TEXT NOT NULL,
                full_name TEXT NOT NULL,
                role TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
            """)

            # User Login Audit Trail
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS login_audit (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT,
                login_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                status TEXT,
                ip_address TEXT DEFAULT '127.0.0.1'
            )
            """)

            # Auth Logs Table
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS auth_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                case_id TEXT,
                timestamp TEXT,
                log_type TEXT,
                user TEXT,
                source_ip TEXT,
                service TEXT,
                event_type TEXT,
                status TEXT,
                raw_message TEXT,
                anomaly_score REAL DEFAULT 0.0,
                heuristic_score REAL DEFAULT 0.0,
                threat_score REAL DEFAULT 0.0,
                priority TEXT DEFAULT 'LOW',
                FOREIGN KEY(case_id) REFERENCES cases(case_id)
            )
            """)

            # Browser Artifacts Table
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS browser_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                case_id TEXT,
                timestamp TEXT,
                url TEXT,
                domain TEXT,
                title TEXT,
                visit_count INTEGER DEFAULT 1,
                category TEXT DEFAULT 'General',
                anomaly_score REAL DEFAULT 0.0,
                heuristic_score REAL DEFAULT 0.0,
                threat_score REAL DEFAULT 0.0,
                priority TEXT DEFAULT 'LOW',
                FOREIGN KEY(case_id) REFERENCES cases(case_id)
            )
            """)

            # Summary & Triage Stats Table
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS case_summaries (
                case_id TEXT PRIMARY KEY,
                total_artifacts INTEGER,
                overall_threat_score REAL,
                critical_count INTEGER,
                high_count INTEGER,
                medium_count INTEGER,
                low_count INTEGER,
                FOREIGN KEY(case_id) REFERENCES cases(case_id)
            )
            """)
            
            # Migrations for existing databases
            try:
                cursor.execute("ALTER TABLE auth_logs ADD COLUMN heuristic_score REAL DEFAULT 0.0")
            except Exception:
                pass

            try:
                cursor.execute("ALTER TABLE browser_history ADD COLUMN heuristic_score REAL DEFAULT 0.0")
            except Exception:
                pass

            conn.commit()

    def save_case(self, case_id, case_name, investigator, md5_hash, sha256_hash):
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
            INSERT OR REPLACE INTO cases (case_id, case_name, investigator, md5_hash, sha256_hash)
            VALUES (?, ?, ?, ?, ?)
            """, (case_id, case_name, investigator, md5_hash, sha256_hash))
            conn.commit()

    def save_auth_logs(self, case_id, df):
        if df.empty:
            return
        df_copy = df.copy()
        df_copy['case_id'] = case_id
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("PRAGMA table_info(auth_logs)")
            table_cols = [col[1] for col in cursor.fetchall()]
            save_cols = [c for c in df_copy.columns if c in table_cols]
            df_copy[save_cols].to_sql('auth_logs', conn, if_exists='append', index=False)

    def save_browser_history(self, case_id, df):
        if df.empty:
            return
        df_copy = df.copy()
        df_copy['case_id'] = case_id
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("PRAGMA table_info(browser_history)")
            table_cols = [col[1] for col in cursor.fetchall()]
            save_cols = [c for c in df_copy.columns if c in table_cols]
            df_copy[save_cols].to_sql('browser_history', conn, if_exists='append', index=False)

    def get_auth_logs(self, case_id=None):
        with self.get_connection() as conn:
            query = "SELECT * FROM auth_logs"
            params = []
            if case_id:
                query += " WHERE case_id = ?"
                params.append(case_id)
            return pd.read_sql_query(query, conn, params=params)

    def get_browser_history(self, case_id=None):
        with self.get_connection() as conn:
            query = "SELECT * FROM browser_history"
            params = []
            if case_id:
                query += " WHERE case_id = ?"
                params.append(case_id)
            return pd.read_sql_query(query, conn, params=params)

    def get_case(self, case_id):
        with self.get_connection() as conn:
            return pd.read_sql_query("SELECT * FROM cases WHERE case_id = ?", conn, params=[case_id])

    def clear_case_data(self, case_id):
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("DELETE FROM auth_logs WHERE case_id = ?", (case_id,))
            cursor.execute("DELETE FROM browser_history WHERE case_id = ?", (case_id,))
            cursor.execute("DELETE FROM cases WHERE case_id = ?", (case_id,))
            cursor.execute("DELETE FROM case_summaries WHERE case_id = ?", (case_id,))
            conn.commit()

    def get_user(self, username):
        with self.get_connection() as conn:
            return pd.read_sql_query("SELECT * FROM users WHERE username = ?", conn, params=[username])

    def create_user(self, username, password_hash, full_name, role):
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
            INSERT OR REPLACE INTO users (username, password_hash, full_name, role)
            VALUES (?, ?, ?, ?)
            """, (username, password_hash, full_name, role))
            conn.commit()

    def log_login_attempt(self, username, status, ip_address='127.0.0.1'):
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
            INSERT INTO login_audit (username, status, ip_address)
            VALUES (?, ?, ?)
            """, (username, status, ip_address))
            conn.commit()

