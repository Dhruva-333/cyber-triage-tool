-- Cyber Triage Tool SQLite Database Schema

CREATE TABLE IF NOT EXISTS investigators (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    full_name TEXT NOT NULL,
    badge_id TEXT,
    role TEXT DEFAULT 'Forensic Analyst',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS cases (
    case_id TEXT PRIMARY KEY,
    case_name TEXT NOT NULL,
    investigator TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    notes TEXT
);

CREATE TABLE IF NOT EXISTS evidence_files (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT,
    file_name TEXT NOT NULL,
    file_type TEXT NOT NULL,
    file_size INTEGER,
    sha256_hash TEXT,
    uploaded_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(case_id) REFERENCES cases(case_id)
);

CREATE TABLE IF NOT EXISTS auth_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT,
    timestamp TIMESTAMP,
    username TEXT,
    ip_address TEXT,
    event_type TEXT,
    status TEXT,
    auth_method TEXT,
    raw_entry TEXT,
    FOREIGN KEY(case_id) REFERENCES cases(case_id)
);

CREATE TABLE IF NOT EXISTS browser_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT,
    timestamp TIMESTAMP,
    url TEXT,
    domain TEXT,
    page_title TEXT,
    visit_count INTEGER,
    search_query TEXT,
    FOREIGN KEY(case_id) REFERENCES cases(case_id)
);

CREATE TABLE IF NOT EXISTS win_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT,
    timestamp TIMESTAMP,
    event_id INTEGER,
    source TEXT,
    description TEXT,
    user_account TEXT,
    computer TEXT,
    raw_entry TEXT,
    FOREIGN KEY(case_id) REFERENCES cases(case_id)
);

CREATE TABLE IF NOT EXISTS network_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT,
    timestamp TIMESTAMP,
    source_ip TEXT,
    destination_ip TEXT,
    destination_port INTEGER,
    protocol TEXT,
    data_transfer_bytes INTEGER,
    flags TEXT,
    raw_entry TEXT,
    FOREIGN KEY(case_id) REFERENCES cases(case_id)
);

CREATE TABLE IF NOT EXISTS memory_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT,
    timestamp TIMESTAMP,
    process_name TEXT,
    process_id INTEGER,
    parent_process_id INTEGER,
    indicator_type TEXT,
    details TEXT,
    raw_entry TEXT,
    FOREIGN KEY(case_id) REFERENCES cases(case_id)
);

CREATE TABLE IF NOT EXISTS key_evidence (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT,
    category TEXT,
    evidence_name TEXT,
    priority TEXT,
    details TEXT,
    source_artifact TEXT,
    timestamp TIMESTAMP,
    FOREIGN KEY(case_id) REFERENCES cases(case_id)
);

CREATE TABLE IF NOT EXISTS threat_indicators (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT,
    artifact_type TEXT,
    artifact_id INTEGER,
    threat_score REAL,
    risk_level TEXT,
    reason TEXT,
    rule_flags TEXT,
    FOREIGN KEY(case_id) REFERENCES cases(case_id)
);
