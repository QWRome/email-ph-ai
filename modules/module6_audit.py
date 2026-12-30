"""
MODULE 6 - Audit & Integrity.
──────────────────────────────
• Hashing (MD5 + SHA-256) at every stage
• Chain-of-custody logging
• Full action audit trail
• Hash verification for tamper detection

Email Forensics AI - Module 6: Forensic Audit & Chain of Custody

Provides:
  • MD5 + SHA-256 hashing at every pipeline stage
  • Chain-of-custody JSON record per analysis
  • Full action audit trail (file-based)
  • Hash verification for tamper detection between stages
"""


import hashlib
import json
import os
from datetime import datetime
import config


class AuditLogger:

    def __init__(self, log_folder=None):
        self.log_dir = config.LOGS_DIR
        self.coc_dir = config.CHAIN_OF_CUSTODY_DIR
        os.makedirs(self.log_dir, exist_ok=True)
        os.makedirs(self.coc_dir, exist_ok=True)
        self.log_file = os.path.join(self.log_dir, 'audit.log')

        # In-memory evidence hash store for cross-stage verification
        # { analysis_id: { 'md5': ..., 'sha256': ..., 'sha1': ... } }
        self._evidence_hashes = {}

    # ══════════════════════════════════════════════════════
    #  HASHING
    # ══════════════════════════════════════════════════════

    def compute_hashes(self, data):
        """
        Compute MD5, SHA-256, and SHA-1 of arbitrary data.
        Accepts str, bytes, dict, or list.
        Returns dict with 'md5', 'sha256', 'sha1'.
        """
        if isinstance(data, (dict, list)):
            raw = json.dumps(data, sort_keys=True, default=str).encode('utf-8')
        elif isinstance(data, str):
            raw = data.encode('utf-8', errors='ignore')
        elif isinstance(data, bytes):
            raw = data
        else:
            raw = str(data).encode('utf-8')

        return {
            'md5': hashlib.md5(raw).hexdigest(),
            'sha256': hashlib.sha256(raw).hexdigest(),
            'sha1': hashlib.sha1(raw).hexdigest()
        }

    # ══════════════════════════════════════════════════════
    #  TAMPER DETECTION  —  hash verification
    # ══════════════════════════════════════════════════════

    def verify_integrity(self, data, expected_hashes):
        """
        Compare current MD5 + SHA-256 of *data* against *expected_hashes*.
        Returns (passed: bool, report: dict).
        """
        current = self.compute_hashes(data)
        checks = {}
        all_passed = True

        for algo in ('md5', 'sha256'):
            expected = expected_hashes.get(algo, '')
            actual = current.get(algo, '')
            match = (expected == actual)
            checks[algo] = {
                'expected': expected,
                'actual': actual,
                'match': match
            }
            if expected and not match:
                all_passed = False

        return all_passed, {
            'verified': all_passed,
            'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'checks': checks
        }

    def verify_evidence(self, analysis_id, current_evidence_data):
        """
        Standalone check: compare evidence against the hash recorded when
        the chain of custody was first created.
        Returns (passed: bool, report: dict).
        """
        original = self._evidence_hashes.get(analysis_id)

        # Fallback: read from CoC file on disk
        if not original:
            coc = self._load_coc(analysis_id)
            if coc and 'evidence_hashes' in coc:
                original = coc['evidence_hashes']
                self._evidence_hashes[analysis_id] = original

        if not original:
            return False, {'error': 'No reference hashes found for this analysis'}

        passed, report = self.verify_integrity(current_evidence_data, original)

        self._write_log_line(
            action='HASH_VERIFICATION',
            analysis_id=analysis_id,
            details=f'Standalone verification: {"PASSED" if passed else "FAILED"}',
            hash_value=original.get('sha256', '')
        )
        return passed, report

    # ══════════════════════════════════════════════════════
    #  AUDIT TRAIL  —  text log file
    # ══════════════════════════════════════════════════════

    def log(self, action, analysis_id='', details='', examiner='System',
            case_id='', hash_value='', evidence_data=None):
        """
        General-purpose audit entry.
        If *evidence_data* is provided its SHA-256 is computed automatically.
        """
        ev_hash = hash_value
        if evidence_data:
            ev_hash = self.compute_hashes(evidence_data)['sha256']

        self._write_log_line(
            action=action,
            analysis_id=analysis_id,
            examiner=examiner,
            case_id=case_id,
            details=details,
            hash_value=ev_hash
        )

    def _write_log_line(self, action, analysis_id='', examiner='System',
                        case_id='', details='', hash_value=''):
        """Append one structured line to the log file."""
        ts = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        line = (
            f"[{ts}] ACTION={action} | ID={analysis_id} | "
            f"EXAMINER={examiner} | CASE={case_id} | {details}"
        )
        if hash_value:
            line += f" | SHA256={hash_value}"
        try:
            with open(self.log_file, 'a', encoding='utf-8') as f:
                f.write(line + '\n')
        except Exception as e:
            print(f"[!] audit log write error: {e}")

    # ══════════════════════════════════════════════════════
    #  CHAIN OF CUSTODY  —  JSON record per analysis
    # ══════════════════════════════════════════════════════

    def init_chain_of_custody(self, analysis_id, case_id, examiner,
                              evidence_data):
        """
        Create the chain-of-custody record.
        Computes MD5 + SHA-256 + SHA-1 of the raw evidence and stores them
        as the reference for every subsequent integrity check.
        Returns the hash dict.
        """
        hashes = self.compute_hashes(evidence_data)
        self._evidence_hashes[analysis_id] = hashes

        size = (len(evidence_data.encode('utf-8', errors='ignore'))
                if isinstance(evidence_data, str) else len(evidence_data))

        coc = {
            'analysis_id': analysis_id,
            'case_id': case_id,
            'initiated_by': examiner,
            'initiated_at': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'evidence_hashes': {
                'md5': hashes['md5'],
                'sha256': hashes['sha256'],
                'sha1': hashes['sha1']
            },
            'evidence_size_bytes': size,
            'stages': [],
            'integrity_checks': [],
            'finalized': False,
            'tamper_detected': False
        }

        self._save_coc(analysis_id, coc)

        self._write_log_line(
            action='COC_INIT',
            analysis_id=analysis_id,
            examiner=examiner,
            case_id=case_id,
            details=(f'Chain of custody created. '
                     f'MD5={hashes["md5"]} SHA256={hashes["sha256"]}'),
            hash_value=hashes['sha256']
        )
        return hashes

    # ──────────────────────────────────────────────────────
    #  Per-stage logging  (THE CORE METHOD)
    # ──────────────────────────────────────────────────────

    def log_stage(self, analysis_id, stage_num, stage_name,
                  evidence_data, stage_output, examiner, case_id,
                  details=''):
        """
        Called once per pipeline stage.

        1. Hashes *evidence_data*      (MD5 + SHA-256)
        2. Verifies against the initial evidence hash  (tamper detection)
        3. Hashes *stage_output*       (MD5 + SHA-256)
        4. Appends structured entry to the text audit log
        5. Updates the chain-of-custody JSON file

        Returns a dict with all hashes and the integrity flag.
        """
        ts = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

        # 1 — Hash current evidence
        evidence_hashes = self.compute_hashes(evidence_data)

        # 2 — Hash stage output
        if stage_output is not None:
            output_hashes = self.compute_hashes(stage_output)
        else:
            output_hashes = {'md5': '', 'sha256': '', 'sha1': ''}

        # 3 — Verify evidence integrity against stored original
        integrity_ok = True
        integrity_report = {}

        original = self._evidence_hashes.get(analysis_id)
        if not original:
            coc = self._load_coc(analysis_id)
            if coc and 'evidence_hashes' in coc:
                original = coc['evidence_hashes']
                self._evidence_hashes[analysis_id] = original

        if original:
            integrity_ok, integrity_report = self.verify_integrity(
                evidence_data, original
            )

        status_str = 'VERIFIED' if integrity_ok else 'TAMPER_DETECTED'

        # 4 — Build stage record
        stage_record = {
            'stage': stage_num,
            'name': stage_name,
            'timestamp': ts,
            'examiner': examiner,
            'details': details,
            'evidence_hash_md5': evidence_hashes['md5'],
            'evidence_hash_sha256': evidence_hashes['sha256'],
            'output_hash_md5': output_hashes['md5'],
            'output_hash_sha256': output_hashes['sha256'],
            'integrity_verified': integrity_ok,
            'integrity_status': status_str
        }

        # 5 — Write audit log line
        self._write_log_line(
            action=f'STAGE_{stage_num}_{stage_name}',
            analysis_id=analysis_id,
            examiner=examiner,
            case_id=case_id,
            details=(f'{details} | Integrity={status_str} | '
                     f'Ev_MD5={evidence_hashes["md5"][:16]}… | '
                     f'Out_MD5={output_hashes["md5"][:16]}…'),
            hash_value=evidence_hashes['sha256']
        )

        # 6 — Update CoC JSON
        coc = self._load_coc(analysis_id)
        if coc:
            coc['stages'].append(stage_record)
            coc['integrity_checks'].append({
                'stage': stage_num,
                'timestamp': ts,
                'status': 'PASSED' if integrity_ok else 'FAILED',
                'details': integrity_report
            })
            if not integrity_ok:
                coc['tamper_detected'] = True
            self._save_coc(analysis_id, coc)

        if not integrity_ok:
            print(f"  [!!] TAMPER DETECTED at stage {stage_num} "
                  f"for analysis {analysis_id}")

        return {
            'evidence_hashes': evidence_hashes,
            'output_hashes': output_hashes,
            'integrity_verified': integrity_ok,
            'stage_record': stage_record
        }

    # ──────────────────────────────────────────────────────
    #  Finalization
    # ──────────────────────────────────────────────────────

    def finalize(self, analysis_id, examiner, case_id, final_result):
        """
        Close out the audit trail:
        • Hash the final result
        • Mark CoC as finalized
        • Record whether all integrity checks passed
        """
        ts = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        result_hashes = self.compute_hashes(final_result)

        coc = self._load_coc(analysis_id)
        if coc:
            coc['finalized'] = True
            coc['finalized_at'] = ts
            coc['finalized_by'] = examiner
            coc['final_result_hash_md5'] = result_hashes['md5']
            coc['final_result_hash_sha256'] = result_hashes['sha256']
            coc['total_stages_completed'] = len(coc.get('stages', []))
            coc['all_integrity_checks_passed'] = not coc.get(
                'tamper_detected', False)

            if isinstance(final_result, dict):
                coc['final_verdict'] = final_result.get('verdict', 'Unknown')
                coc['final_confidence'] = final_result.get('confidence', 0)

            self._save_coc(analysis_id, coc)

        self._write_log_line(
            action='AUDIT_FINALIZED',
            analysis_id=analysis_id,
            examiner=examiner,
            case_id=case_id,
            details=(f'Audit closed. Result_SHA256='
                     f'{result_hashes["sha256"][:32]}… '
                     f'All integrity checks passed: '
                     f'{not coc.get("tamper_detected", True) if coc else "?"}'),
            hash_value=result_hashes['sha256']
        )

        # Free memory
        self._evidence_hashes.pop(analysis_id, None)

    # ══════════════════════════════════════════════════════
    #  RETRIEVAL / EXPORT
    # ══════════════════════════════════════════════════════

    def get_chain_of_custody(self, analysis_id):
        """Return full chain-of-custody dict for an analysis, or None."""
        return self._load_coc(analysis_id)

    def get_audit_trail(self, analysis_id=None):
        """
        Return audit-log entries as a list of strings.
        Optionally filtered to a single analysis.
        """
        entries = []
        try:
            with open(self.log_file, 'r', encoding='utf-8') as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    if analysis_id:
                        if f'ID={analysis_id}' in line:
                            entries.append(line)
                    else:
                        entries.append(line)
        except FileNotFoundError:
            pass
        return entries

    def export_full_trail(self, analysis_id, output_path=None):
        """
        Export a combined JSON containing the audit log entries
        *and* the chain-of-custody record for a single analysis.
        """
        data = {
            'exported_at': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'analysis_id': analysis_id,
            'audit_entries': self.get_audit_trail(analysis_id),
            'chain_of_custody': self._load_coc(analysis_id)
        }
        if output_path:
            try:
                with open(output_path, 'w', encoding='utf-8') as f:
                    json.dump(data, f, indent=2, default=str)
            except Exception as e:
                print(f"[!] export error: {e}")
        return data

    # ══════════════════════════════════════════════════════
    #  INTERNAL  —  CoC file I/O
    # ══════════════════════════════════════════════════════

    def _coc_path(self, analysis_id):
        return os.path.join(self.coc_dir, f'{analysis_id}_coc.json')

    def _save_coc(self, analysis_id, data):
        try:
            with open(self._coc_path(analysis_id), 'w',
                      encoding='utf-8') as f:
                json.dump(data, f, indent=2, default=str)
        except Exception as e:
            print(f"[!] CoC save error: {e}")

    def _load_coc(self, analysis_id):
        path = self._coc_path(analysis_id)
        try:
            if os.path.exists(path):
                with open(path, 'r', encoding='utf-8') as f:
                    return json.load(f)
        except Exception as e:
            print(f"[!] CoC load error: {e}")
        return None



"""
import hashlib
import json
import os
from datetime import datetime, timezone

import db
import config

# ──────────────────────────────────────────────────────────────
class AuditLogger:
    # Central audit / integrity service used by all modules.
    def __init__(self, log_folder):
        self.log_folder = log_folder
# In your AuditLogger class file:
    #def __init__(self, log_folder="logs"): # The ="logs" makes it optional
        #self.log_folder = log_folder
        #os.makedirs(log_folder, exist_ok=True)
    
    # ── hashing ──────────────────────────────────────────────
    @staticmethod
    def compute_file_hashes(filepath: str) -> dict:
        # Return {'md5': '…', 'sha256': '…'} of a file.
        hashes = {alg: hashlib.new(alg) for alg in config.HASH_ALGORITHMS}
        with open(filepath, "rb") as fh:
            while chunk := fh.read(8192):
                for h in hashes.values():
                    h.update(chunk)
        return {alg: h.hexdigest() for alg, h in hashes.items()}

    @staticmethod
    def compute_text_hash(text: str) -> dict:
        # Hash in-memory text (for CSV rows, etc.).
        encoded = text.encode("utf-8", errors="replace")
        return {
            "md5": hashlib.md5(encoded).hexdigest(),
            "sha256": hashlib.sha256(encoded).hexdigest(),
        }

    @staticmethod
    def verify_integrity(filepath: str, expected: dict) -> dict:
        current = AuditLogger.compute_file_hashes(filepath)
        result = {
            "verified": all(current[a] == expected.get(a) for a in current),
            "current": current,
            "expected": expected,
        }
        return result

    # ── audit-log ────────────────────────────────────────────
    @staticmethod
    def log(action: str, module: str, case_id: str = "",
            evidence_id: str = "", analyst: str = "",
            details: str = "", integrity_hash: str = ""):
        # Write one row to the audit_log table + text log file.
        ts = datetime.now(timezone.utc).isoformat()
        analyst = analyst or config.ANALYST_NAME

        conn = db.get_conn()
        conn.execute(
            """"""INSERT INTO audit_log
               (timestamp, action, module, case_id, evidence_id,
                analyst, details, integrity_hash)
               VALUES (?,?,?,?,?,?,?,?)"""""",
            (ts, action, module, case_id, evidence_id,
             analyst, details, integrity_hash),
        )
        conn.commit()
        conn.close()

        # mirror to plain-text log (append)
        log_line = (f"[{ts}] [{module}] [{action}] "
                    f"case={case_id} evidence={evidence_id} "
                    f"analyst={analyst} | {details}\n")
        log_path = os.path.join(config.LOGS_DIR, "audit.log")
        with open(log_path, "a") as f:
            f.write(log_line)

    # ── chain of custody ─────────────────────────────────────
    @staticmethod
    def log_custody(case_id: str, evidence_id: str, action: str,
                    performed_by: str = "", hash_before: str = "",
                    hash_after: str = "", notes: str = ""):
        ts = datetime.now(timezone.utc).isoformat()
        performed_by = performed_by or config.ANALYST_NAME

        conn = db.get_conn()
        conn.execute(
            """"""INSERT INTO chain_of_custody
               (case_id, evidence_id, action, performed_by,
                timestamp, hash_before, hash_after, notes)
               VALUES (?,?,?,?,?,?,?,?)"""""",
            (case_id, evidence_id, action, performed_by,
             ts, hash_before, hash_after, notes),
        )
        conn.commit()
        conn.close()

        # also write a per-case JSON file
        coc_path = os.path.join(config.CHAIN_OF_CUSTODY_DIR,
                                f"{case_id}_coc.json")
        records = []
        if os.path.exists(coc_path):
            with open(coc_path) as f:
                records = json.load(f)
        records.append({
            "timestamp": ts, "evidence_id": evidence_id,
            "action": action, "performed_by": performed_by,
            "hash_before": hash_before, "hash_after": hash_after,
            "notes": notes,
        })
        with open(coc_path, "w") as f:
            json.dump(records, f, indent=2)

    # ── query helpers ────────────────────────────────────────
    @staticmethod
    def get_audit_logs(case_id: str = None, limit: int = 500):
        conn = db.get_conn()
        if case_id:
            rows = conn.execute(
                "SELECT * FROM audit_log WHERE case_id=? "
                "ORDER BY log_id DESC LIMIT ?",
                (case_id, limit),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM audit_log ORDER BY log_id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        conn.close()
        return [dict(r) for r in rows]

    @staticmethod
    def get_chain_of_custody(case_id: str):
        conn = db.get_conn()
        rows = conn.execute(
            "SELECT * FROM chain_of_custody WHERE case_id=? "
            "ORDER BY coc_id ASC", (case_id,),
        ).fetchall()
        conn.close()
        return [dict(r) for r in rows]
"""