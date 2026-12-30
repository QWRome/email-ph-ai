"""
db.py
SQLite database initialisation and connection helper.
"""
import sqlite3
import os
from flask import g
from config import DATABASE_PATH

DATABASE = DATABASE_PATH


def get_db():
    try:
        if 'db' not in g:
            g.db = sqlite3.connect(DATABASE)
            g.db.row_factory = sqlite3.Row
        return g.db
    except Exception as e:
        print(f"[!] Database connection error: {e}")
        return None


def close_db(e=None):
    try:
        db = g.pop('db', None)
        if db is not None:
            db.close()
    except Exception as e:
        print(f"[!] Database close error: {e}")


def init_db():
    try:
        conn = sqlite3.connect(DATABASE)
        c = conn.cursor()

        c.execute("""
            CREATE TABLE IF NOT EXISTS analyses (
                id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                subject TEXT DEFAULT 'N/A',
                sender TEXT DEFAULT 'N/A',
                recipient TEXT DEFAULT 'N/A',
                verdict TEXT DEFAULT 'Unknown',
                confidence REAL DEFAULT 0,
                risk_level TEXT DEFAULT 'low',
                case_id TEXT DEFAULT '',
                examiner TEXT DEFAULT 'Analyst',
                source TEXT DEFAULT 'text',
                sha256 TEXT DEFAULT '',
                result_json TEXT DEFAULT '{}'
            )
        """)

        c.execute("""
            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                action TEXT NOT NULL,
                details TEXT DEFAULT '',
                examiner TEXT DEFAULT 'System',
                case_id TEXT DEFAULT '',
                hash TEXT DEFAULT ''
            )
        """)

        conn.commit()
        conn.close()
        print("[+] Database initialized")
    except Exception as e:
        print(f"[!] Database init error: {e}")


if __name__ == '__main__':
    init_db()

"""Legacy db.py with hardcoded paths and functions.
import sqlite3
import config


def get_conn():
    """"""Return a new connection with Row factory enabled.""""""
    conn = sqlite3.connect(config.DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """"""Create all tables if they do not exist.""""""
    conn = get_conn()
    conn.executescript(""""""
        CREATE TABLE IF NOT EXISTS cases (
            case_id    TEXT PRIMARY KEY,
            case_name  TEXT NOT NULL,
            description TEXT,
            analyst    TEXT DEFAULT 'Analyst',
            created_at TEXT,
            status     TEXT DEFAULT 'Open'
        );

        CREATE TABLE IF NOT EXISTS evidence (
            evidence_id  TEXT PRIMARY KEY,
            case_id      TEXT,
            filename     TEXT,
            original_path TEXT,
            working_path TEXT,
            file_type    TEXT,
            md5_hash     TEXT,
            sha256_hash  TEXT,
            file_size    INTEGER,
            email_count  INTEGER DEFAULT 0,
            ingested_at  TEXT,
            FOREIGN KEY (case_id) REFERENCES cases(case_id)
        );

        CREATE TABLE IF NOT EXISTS email_records (
            email_id      TEXT PRIMARY KEY,
            evidence_id   TEXT,
            case_id       TEXT,
            subject       TEXT,
            sender        TEXT,
            recipients    TEXT,
            date_sent     TEXT,
            body_text     TEXT,
            headers_json  TEXT,
            has_attachments INTEGER DEFAULT 0,
            FOREIGN KEY (evidence_id) REFERENCES evidence(evidence_id)
        );

        CREATE TABLE IF NOT EXISTS analysis_results (
            result_id       TEXT PRIMARY KEY,
            email_id        TEXT,
            case_id         TEXT,
            classification  TEXT,
            confidence      REAL,
            nb_prob         REAL,
            rf_prob         REAL,
            ensemble_prob   REAL,
            features_json   TEXT,
            indicators_json TEXT,
            top_words_json  TEXT,
            analyzed_at     TEXT,
            FOREIGN KEY (email_id) REFERENCES email_records(email_id)
        );

        CREATE TABLE IF NOT EXISTS audit_log (
            log_id      INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp   TEXT NOT NULL,
            action      TEXT NOT NULL,
            module      TEXT,
            case_id     TEXT,
            evidence_id TEXT,
            analyst     TEXT DEFAULT 'System',
            details     TEXT,
            integrity_hash TEXT
        );

        CREATE TABLE IF NOT EXISTS chain_of_custody (
            coc_id       INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id      TEXT,
            evidence_id  TEXT,
            action       TEXT,
            performed_by TEXT,
            timestamp    TEXT,
            hash_before  TEXT,
            hash_after   TEXT,
            notes        TEXT
        );
    """""")
    conn.commit()
    conn.close()

"""