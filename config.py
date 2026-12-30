"""
Central configuration for the Email Forensics AI system.
"""
import os
import secrets
import tempfile


BASE_DIR = os.path.abspath(os.path.dirname(__file__))
IS_SERVERLESS = bool(os.environ.get("VERCEL") or os.environ.get("AWS_LAMBDA_FUNCTION_NAME"))
RUNTIME_ROOT = tempfile.gettempdir() if IS_SERVERLESS else BASE_DIR

MODELS_DIR = os.path.join(BASE_DIR, "models")
EVIDENCE_DIR = os.path.join(RUNTIME_ROOT, "evidence")
EVIDENCE_ORIGINAL = os.path.join(EVIDENCE_DIR, "original")
EVIDENCE_WORKING = os.path.join(EVIDENCE_DIR, "working_copies")
CHAIN_OF_CUSTODY_DIR = os.path.join(EVIDENCE_DIR, "chain_of_custody")
REPORTS_DIR = os.path.join(RUNTIME_ROOT, "reports")
LOGS_DIR = os.path.join(RUNTIME_ROOT, "logs")
DATASET_DIR = os.path.join(BASE_DIR, "dataset")
UPLOAD_DIR = os.path.join(RUNTIME_ROOT, "uploads")
DATABASE_PATH = os.path.join(RUNTIME_ROOT, "forensics.db")

TFIDF_PATH = os.path.join(MODELS_DIR, "tfidf_vectorizer.joblib")
NB_MODEL = os.path.join(MODELS_DIR, "naive_bayes.joblib")
RF_MODEL = os.path.join(MODELS_DIR, "random_forest.joblib")
FEAT_NAMES = os.path.join(MODELS_DIR, "feature_names.joblib")

HASH_ALGORITHMS = ["md5", "sha256"]
ANALYST_NAME = "Digital Forensics Analyst"
NB_WEIGHT = 0.6
RF_WEIGHT = 0.4


def ensure_runtime_directory(path):
    os.makedirs(path, exist_ok=True)


for runtime_directory in (
    EVIDENCE_ORIGINAL,
    EVIDENCE_WORKING,
    CHAIN_OF_CUSTODY_DIR,
    REPORTS_DIR,
    LOGS_DIR,
    UPLOAD_DIR,
):
    ensure_runtime_directory(runtime_directory)


class Config:
    BASE_DIR = BASE_DIR
    SECRET_KEY = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
    UPLOAD_FOLDER = UPLOAD_DIR
    MAX_CONTENT_LENGTH = 50 * 1024 * 1024
    DATABASE = DATABASE_PATH
    MODELS_DIR = MODELS_DIR
    EVIDENCE_DIR = EVIDENCE_DIR
    REPORTS_DIR = REPORTS_DIR
    LOGS_DIR = LOGS_DIR
    ALLOWED_EXTENSIONS = {"eml", "txt"}