import sqlite3
import os
from config import Config

def get_db_connection():
    os.makedirs(os.path.dirname(Config.DATABASE_PATH), exist_ok=True)
    conn = sqlite3.connect(Config.DATABASE_PATH, timeout=5.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 5000")
    conn.execute("PRAGMA journal_mode = WAL")
    return conn

def init_db():
    conn = get_db_connection()
    cursor = conn.cursor()
    
    # User accounts
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'analyst',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
    """)
    
    # Incident logs
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS incident_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        src_ip TEXT NOT NULL,
        dst_ip TEXT NOT NULL,
        src_port INTEGER,
        dst_port INTEGER,
        protocol TEXT NOT NULL,
        predicted_label TEXT NOT NULL,
        is_malicious INTEGER NOT NULL DEFAULT 1,
        confidence REAL NOT NULL,
        severity TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'Active',
        mitigation_applied TEXT,
        flow_summary TEXT
    )
    """)
    
    # Mitigation actions audit trail
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS mitigation_actions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        incident_id INTEGER,
        action_type TEXT NOT NULL,
        target TEXT NOT NULL,
        command_syntax TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'Logged',
        executed_by TEXT NOT NULL,
        timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (incident_id) REFERENCES incident_logs (id) ON DELETE SET NULL
    )
    """)
    
    # ISO/IEC 25010:2023 Review submissions
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS iso25010_evaluations (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        evaluator_name TEXT NOT NULL,
        evaluator_role TEXT NOT NULL,
        functional_suitability REAL NOT NULL,
        performance_efficiency REAL NOT NULL,
        compatibility REAL NOT NULL,
        interaction_capability REAL NOT NULL,
        reliability REAL NOT NULL,
        security REAL NOT NULL,
        maintainability REAL NOT NULL,
        flexibility REAL NOT NULL,
        safety REAL NOT NULL,
        overall_score REAL NOT NULL,
        feedback_comments TEXT,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
    """)

    # System audit logs for all operator actions
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS system_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        username TEXT NOT NULL,
        role TEXT NOT NULL,
        action_type TEXT NOT NULL,
        description TEXT NOT NULL,
        client_ip TEXT
    )
    """)

    conn.commit()
    conn.close()

