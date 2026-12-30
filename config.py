"""
config.py
Central configuration for the Email Forensics AI system.
All paths, constants, and tuneable parameters live here.
"""
import os
import secrets

class Config:
    BASE_DIR = os.path.abspath(os.path.dirname(__file__))
    SECRET_KEY = os.environ.get('SECRET_KEY') or secrets.token_hex(32)
    UPLOAD_FOLDER = os.path.join(BASE_DIR, 'uploads')
    MAX_CONTENT_LENGTH = 25 * 1024 * 1024
    DATABASE = os.path.join(BASE_DIR, 'forensics.db')
    MODELS_DIR = os.path.join(BASE_DIR, 'models')
    EVIDENCE_DIR = os.path.join(BASE_DIR, 'evidence')
    REPORTS_DIR = os.path.join(BASE_DIR, 'reports')
    LOGS_DIR = os.path.join(BASE_DIR, 'logs')
    ALLOWED_EXTENSIONS = {'eml', 'txt'}

"""Legacy config.py with hardcoded paths and constants.
This is kept for reference and backward compatibility, but the new Config class should be used for all new code.
import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))


# ── directory paths ──────────────────────────────────────────
EVIDENCE_DIR         = os.path.join(BASE_DIR, "evidence")
EVIDENCE_ORIGINAL    = os.path.join(EVIDENCE_DIR, "original")
EVIDENCE_WORKING     = os.path.join(EVIDENCE_DIR, "working_copies")
CHAIN_OF_CUSTODY_DIR = os.path.join(EVIDENCE_DIR, "chain_of_custody")
MODELS_DIR           = os.path.join(BASE_DIR, "models")
REPORTS_DIR          = os.path.join(BASE_DIR, "reports")
LOGS_DIR             = os.path.join(BASE_DIR, "logs")
DATASET_DIR          = os.path.join(BASE_DIR, "dataset")
UPLOAD_DIR           = os.path.join(BASE_DIR, "uploads")

# ── database ─────────────────────────────────────────────────
DATABASE_PATH = os.path.join(BASE_DIR, "forensics.db")

# ── saved-model filenames ────────────────────────────────────
TFIDF_PATH   = os.path.join(MODELS_DIR, "tfidf_vectorizer.joblib")
NB_MODEL     = os.path.join(MODELS_DIR, "naive_bayes.joblib")
RF_MODEL     = os.path.join(MODELS_DIR, "random_forest.joblib")
FEAT_NAMES   = os.path.join(MODELS_DIR, "feature_names.joblib")

# ── flask ────────────────────────────────────────────────────
SECRET_KEY         = "change-this-to-a-real-secret"
MAX_CONTENT_LENGTH = 50 * 1024 * 1024          # 50 MB - size of evidence.

# ── forensic ─────────────────────────────────────────────────
HASH_ALGORITHMS = ["md5", "sha256"]
ANALYST_NAME    = "Digital Forensics Analyst"

# ── keyword / pattern lists ──────────────────────────────────
URGENCY_KEYWORDS = [
    "urgent", "immediate", "action required", "verify your account",
    "suspended", "unauthorized", "confirm your identity", "click here",
    "limited time", "act now", "expire", "deadline", "warning",
    "alert", "important", "security notice", "unusual activity",
    "verify", "confirm", "update your", "validate", "mandatory",
    "final notice", "account will be closed", "within 24 hours",
]

SUSPICIOUS_TLDS = [
    ".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top",
    ".club", ".online", ".site", ".icu", ".buzz", ".fit",
]

URL_SHORTENERS = [
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly",
    "is.gd", "buff.ly", "adf.ly", "tiny.cc", "lnkd.in",
    "rb.gy", "shorturl.at",
]

# ── ensemble weights ─────────────────────────────────────────
NB_WEIGHT = 0.6
RF_WEIGHT = 0.4

# ── auto-create directories ─────────────────────────────────
for _d in [EVIDENCE_ORIGINAL, EVIDENCE_WORKING,
           CHAIN_OF_CUSTODY_DIR, MODELS_DIR, REPORTS_DIR,
           LOGS_DIR, DATASET_DIR, UPLOAD_DIR]:
    os.makedirs(_d, exist_ok=True)

"""