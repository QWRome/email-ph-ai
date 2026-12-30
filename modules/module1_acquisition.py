"""
MODULE 1 - Email Acquisition & Integrity.
─────────────────────────────────────────────
• Ingest .eml, .mbox, CSV files
• Hash evidence at intake.
• Parse raw email headers + body
• Create write-protected working copies.
• Chain-of-custody logging.
"""


import hashlib
import os
import shutil
from datetime import datetime
import config


class EmailAcquisition:

    def __init__(self):
        self.evidence_dir = config.EVIDENCE_DIR
        for sub in ['original', 'working_copies', 'chain_of_custody']:
            os.makedirs(os.path.join(self.evidence_dir, sub), exist_ok=True)

    def acquire(self, email_text, analysis_id):
        """Hash email, preserve original, create working copy."""
        result = {
            'sha256': '',
            'md5': '',
            'sha1': '',
            'original_path': '',
            'working_path': '',
            'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        }

        try:
            content = email_text.encode('utf-8', errors='ignore')

            result['sha256'] = hashlib.sha256(content).hexdigest()
            result['md5'] = hashlib.md5(content).hexdigest()
            result['sha1'] = hashlib.sha1(content).hexdigest()

            # Save original
            orig_path = os.path.join(self.evidence_dir, 'original', f'{analysis_id}.eml')
            with open(orig_path, 'w', encoding='utf-8', errors='ignore') as f:
                f.write(email_text)
            result['original_path'] = orig_path

            # Working copy
            work_path = os.path.join(self.evidence_dir, 'working_copies', f'{analysis_id}.eml')
            shutil.copy2(orig_path, work_path)
            result['working_path'] = work_path

            # Chain of custody entry
            coc_path = os.path.join(self.evidence_dir, 'chain_of_custody', f'{analysis_id}.txt')
            with open(coc_path, 'w') as f:
                f.write(f"Chain of Custody - {analysis_id}\n")
                f.write(f"{'='*50}\n")
                f.write(f"Acquired: {result['timestamp']}\n")
                f.write(f"SHA256: {result['sha256']}\n")
                f.write(f"MD5: {result['md5']}\n")
                f.write(f"SHA1: {result['sha1']}\n")
                f.write(f"Original: {orig_path}\n")
                f.write(f"Working Copy: {work_path}\n")

        except Exception as e:
            print(f"[!] Acquisition error: {e}")
            content = email_text.encode('utf-8', errors='ignore')
            result['sha256'] = hashlib.sha256(content).hexdigest()
            result['md5'] = hashlib.md5(content).hexdigest()
            result['sha1'] = hashlib.sha1(content).hexdigest()

        return result


"""
import email
import email.policy
import json
import mailbox
import os
import shutil
import uuid
from datetime import datetime, timezone

import pandas as pd

import config
import db
from .module6_audit import AuditLogger

audit = AuditLogger("logs")# Initialize the AuditLogger with a log folder (e.g., "logs/"). This will be used for all audit logging in this module and can be shared across modules.


class EvidenceAcquisition:
    """"""Handles all evidence ingestion and case management.""""""
    def __init__(self, upload_folder, working_folder, audit_manager):
        self.upload_folder = upload_folder
        self.working_folder = working_folder
        self.audit_manager = audit_manager

    # ── case management ─────────────────────────────────────
    @staticmethod
    def create_case(case_name: str, description: str = "",
                    analyst: str = "") -> str:
        case_id = f"CASE-{uuid.uuid4().hex[:8].upper()}"
        ts = datetime.now(timezone.utc).isoformat()
        analyst = analyst or getattr(config, 'ANALYST_NAME', 'Unknown Analyst')
        #! Changed from config.ANALYST_NAME to getattr for better error handling.

        conn = db.get_conn()
        conn.execute(
            "INSERT INTO cases VALUES (?,?,?,?,?,?)",
            (case_id, case_name, description, analyst, ts, "Open"),
        )
        conn.commit()
        conn.close()

        # create per-case directories
        for sub in [config.EVIDENCE_ORIGINAL, config.EVIDENCE_WORKING]:
            os.makedirs(os.path.join(sub, case_id), exist_ok=True)

        audit.log("CASE_CREATED", "Module1", case_id=case_id,
                  analyst=analyst,
                  details=f"Case '{case_name}' created")
        return case_id

    # ── ingest file ──────────────────────────────────────────
    @staticmethod
    def ingest_file(case_id: str, src_path: str,
                    filename: str) -> dict:
        """"""
        1. Hash the original file
        2. Copy to evidence/original/<case>/
        3. Copy to evidence/working_copies/<case>/
        4. Parse into email records
        5. Log chain of custody
        """"""
        evidence_id = f"EV-{uuid.uuid4().hex[:8].upper()}"
        ts = datetime.now(timezone.utc).isoformat()

        # 1 — hash original
        hashes = audit.compute_file_hashes(src_path)
        file_size = os.path.getsize(src_path)
        ext = os.path.splitext(filename)[1].lower()

        # 2 — copy to original (read-only archive)
        orig_dir = os.path.join(config.EVIDENCE_ORIGINAL, case_id)
        orig_path = os.path.join(orig_dir, f"{evidence_id}_{filename}")
        shutil.copy2(src_path, orig_path)
        os.chmod(orig_path, 0o444)       # write-block

        # 3 — copy to working
        work_dir = os.path.join(config.EVIDENCE_WORKING, case_id)
        work_path = os.path.join(work_dir, f"{evidence_id}_{filename}")
        shutil.copy2(src_path, work_path)

        # verify copy integrity
        work_hashes = audit.compute_file_hashes(work_path)
        assert work_hashes == hashes, "Copy integrity check failed!"

        # 4 — parse
        emails = EvidenceAcquisition._parse_file(work_path, ext,
                                                  evidence_id, case_id)

        # 5 — persist evidence record
        conn = db.get_conn()
        conn.execute(
            "INSERT INTO evidence VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (evidence_id, case_id, filename, orig_path, work_path,
             ext, hashes["md5"], hashes["sha256"],
             file_size, len(emails), ts),
        )
        conn.commit()
        conn.close()

        # 6 — chain of custody
        audit.log_custody(case_id, evidence_id,
                          "EVIDENCE_INGESTED",
                          hash_before=hashes["sha256"],
                          hash_after=work_hashes["sha256"],
                          notes=f"File '{filename}' ingested. "
                                f"{len(emails)} email(s) parsed.")
        audit.log("EVIDENCE_INGESTED", "Module1",
                  case_id=case_id, evidence_id=evidence_id,
                  details=f"{filename} | MD5={hashes['md5']} | "
                          f"SHA256={hashes['sha256']} | "
                          f"emails_parsed={len(emails)}")

        return {
            "evidence_id": evidence_id,
            "hashes": hashes,
            "email_count": len(emails),
            "emails": emails,
        }

    # ── parse dispatcher ─────────────────────────────────────
    @staticmethod
    def _parse_file(path, ext, evidence_id, case_id):
        if ext == ".eml":
            return EvidenceAcquisition._parse_eml(path, evidence_id,
                                                   case_id)
        elif ext == ".mbox":
            return EvidenceAcquisition._parse_mbox(path, evidence_id,
                                                    case_id)
        elif ext == ".csv":
            return EvidenceAcquisition._parse_csv(path, evidence_id,
                                                   case_id)
        else:
            # try treating as eml
            return EvidenceAcquisition._parse_eml(path, evidence_id,
                                                   case_id)

    # ── .eml ─────────────────────────────────────────────────
    @staticmethod
    def _parse_eml(path, evidence_id, case_id):
        with open(path, "rb") as f:
            msg = email.message_from_binary_file(
                f, policy=email.policy.default)
        rec = EvidenceAcquisition._msg_to_record(msg, evidence_id,
                                                  case_id)
        EvidenceAcquisition._save_email_record(rec)
        return [rec]

    # ── .mbox ────────────────────────────────────────────────
    @staticmethod
    def _parse_mbox(path, evidence_id, case_id):
        mbox = mailbox.mbox(path)
        records = []
        for msg in mbox:
            rec = EvidenceAcquisition._msg_to_record(msg, evidence_id,
                                                      case_id)
            EvidenceAcquisition._save_email_record(rec)
            records.append(rec)
        return records

    # ── .csv (Kaggle-format) ─────────────────────────────────
    @staticmethod
    def _parse_csv(path, evidence_id, case_id):
        df = pd.read_csv(path)
        # normalise column names
        col_map = {}
        for c in df.columns:
            cl = c.strip().lower()
            if "text" in cl or "body" in cl or "content" in cl or "message" in cl:
                col_map["text"] = c
            if "type" in cl or "label" in cl or "class" in cl:
                col_map["label"] = c
            if "subject" in cl:
                col_map["subject"] = c
            if "sender" in cl or "from" in cl:
                col_map["sender"] = c

        text_col = col_map.get("text", df.columns[0])
        label_col = col_map.get("label", None)

        records = []
        for idx, row in df.iterrows():
            body = str(row[text_col]) if pd.notna(row[text_col]) else ""
            eid = f"EM-{uuid.uuid4().hex[:8].upper()}"
            subject = str(row.get(col_map.get("subject", ""), ""))
            sender  = str(row.get(col_map.get("sender", ""), ""))
            rec = {
                "email_id": eid,
                "evidence_id": evidence_id,
                "case_id": case_id,
                "subject": subject,
                "sender": sender,
                "recipients": "",
                "date_sent": "",
                "body_text": body,
                "headers_json": json.dumps({}),
                "has_attachments": 0,
            }
            if label_col and pd.notna(row[label_col]):
                rec["known_label"] = str(row[label_col])
            EvidenceAcquisition._save_email_record(rec)
            records.append(rec)
        return records

    # ── email.Message → dict ─────────────────────────────────
    @staticmethod
    def _msg_to_record(msg, evidence_id, case_id):
        eid = f"EM-{uuid.uuid4().hex[:8].upper()}"
        body_text = EvidenceAcquisition._extract_text(msg)
        headers = {k: v for k, v in msg.items()}
        has_attach = int(any(
            p.get_content_disposition() == "attachment"
            for p in msg.walk()))
        return {
            "email_id": eid,
            "evidence_id": evidence_id,
            "case_id": case_id,
            "subject": msg.get("Subject", ""),
            "sender": msg.get("From", ""),
            "recipients": msg.get("To", ""),
            "date_sent": msg.get("Date", ""),
            "body_text": body_text,
            "headers_json": json.dumps(headers),
            "has_attachments": has_attach,
        }

    @staticmethod
    def _extract_text(msg):
        parts = []
        for part in msg.walk():
            ct = part.get_content_type()
            if ct == "text/plain":
                payload = part.get_payload(decode=True)
                if payload:
                    parts.append(payload.decode("utf-8", errors="replace"))
            elif ct == "text/html" and not parts:
                payload = part.get_payload(decode=True)
                if payload:
                    from bs4 import BeautifulSoup
                    soup = BeautifulSoup(
                        payload.decode("utf-8", errors="replace"),
                        "html.parser")
                    parts.append(soup.get_text(separator=" "))
        return "\n".join(parts) if parts else ""

    @staticmethod
    def _save_email_record(rec):
        conn = db.get_conn()
        conn.execute(
            """"""INSERT OR REPLACE INTO email_records
               VALUES (?,?,?,?,?,?,?,?,?,?)"""""",
            (rec["email_id"], rec["evidence_id"], rec["case_id"],
             rec["subject"], rec["sender"], rec["recipients"],
             rec["date_sent"], rec["body_text"],
             rec["headers_json"], rec["has_attachments"]),
        )
        conn.commit()
        conn.close()

    # ── query helpers ────────────────────────────────────────
    @staticmethod
    def get_case(case_id):
        conn = db.get_conn()
        row = conn.execute("SELECT * FROM cases WHERE case_id=?",
                           (case_id,)).fetchone()
        conn.close()
        return dict(row) if row else None

    @staticmethod
    def get_all_cases():
        conn = db.get_conn()
        rows = conn.execute(
            "SELECT * FROM cases ORDER BY created_at DESC"
        ).fetchall()
        conn.close()
        return [dict(r) for r in rows]

    @staticmethod
    def get_evidence_for_case(case_id):
        conn = db.get_conn()
        rows = conn.execute(
            "SELECT * FROM evidence WHERE case_id=?",
            (case_id,),
        ).fetchall()
        conn.close()
        return [dict(r) for r in rows]

    @staticmethod
    def get_emails_for_case(case_id):
        conn = db.get_conn()
        rows = conn.execute(
            "SELECT * FROM email_records WHERE case_id=?",
            (case_id,),
        ).fetchall()
        conn.close()
        return [dict(r) for r in rows]
"""