"""
app.py - Main Flask Application Entry Point.
Digital Forensic Email Analysis System.
"""

import os
import json
import uuid
from datetime import datetime
from flask import (
    Flask, render_template, request, redirect,
    url_for, flash, send_file, g
)
from flask_cors import CORS
from werkzeug.utils import secure_filename

from config import Config, UPLOAD_DIR, EVIDENCE_DIR, REPORTS_DIR, LOGS_DIR
from db import init_db, get_db, close_db

# ── App Setup ────────────────────────────────────────────
app = Flask(__name__)
app.config.from_object(Config)
CORS(app)

for d in [
    UPLOAD_DIR,
    os.path.join(EVIDENCE_DIR, 'original'),
    os.path.join(EVIDENCE_DIR, 'working_copies'),
    os.path.join(EVIDENCE_DIR, 'chain_of_custody'),
    REPORTS_DIR,
    LOGS_DIR,
    app.config['MODELS_DIR'],
]:
    os.makedirs(d, exist_ok=True)

try:
    init_db()
except Exception as e:
    print(f"[!] Database init warning: {e}")

app.teardown_appcontext(close_db)

# ── Module Instances (Lazy Loading) ─────────────────────
acquisition = None
extractor = None
classifier = None
indicator_analyzer = None
report_generator = None
audit_logger = None

def _init_modules():
    """Lazy initialization of modules on first use."""
    global acquisition, extractor, classifier, indicator_analyzer, report_generator, audit_logger
    
    if classifier is not None:
        return  # Already initialized
    
    try:
        from modules.module1_acquisition import EmailAcquisition
        from modules.module2_feature_extraction import FeatureExtractor
        from modules.module3_classifier import EmailClassifier
        from modules.module4_indicators import IndicatorAnalyzer
        from modules.module5_reporting import ReportGenerator
        from modules.module6_audit import AuditLogger
        
        acquisition = EmailAcquisition()
        extractor = FeatureExtractor()
        classifier = EmailClassifier()
        indicator_analyzer = IndicatorAnalyzer()
        report_generator = ReportGenerator()
        audit_logger = AuditLogger()
    except Exception as e:
        print(f"[!] Module initialization error: {e}")
        raise

ALLOWED_EXT = {'eml', 'txt'}


def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXT


# ── Health Check Route (Before everything else) ─────────
@app.route('/health', methods=['GET'])
def health():
    """Health check endpoint for monitoring."""
    return {'status': 'ok', 'message': 'App is running'}, 200


# ── Database Helpers ─────────────────────────────────────

def save_audit_entry(action, details, examiner='System', case_id='',
                     hash_val=''):
    """Write one row to the audit_log DB table."""
    try:
        db = get_db()
        db.execute(
            "INSERT INTO audit_log (timestamp,action,details,examiner,"
            "case_id,hash) VALUES (?,?,?,?,?,?)",
            (datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
             action, details, examiner, case_id, hash_val)
        )
        db.commit()
    except Exception as e:
        print(f"[!] audit db error: {e}")


def save_analysis(result):
    try:
        db = get_db()
        db.execute(
            "INSERT INTO analyses "
            "(id,timestamp,subject,sender,recipient,verdict,confidence,"
            "risk_level,case_id,examiner,source,sha256,result_json) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (result['id'], result['timestamp'], result['subject'],
             result['sender'], result['recipient'], result['verdict'],
             result['confidence'], result['risk_level'], result['case_id'],
             result['examiner'], result['source'], result['sha256'],
             json.dumps(result, default=str))
        )
        db.commit()
    except Exception as e:
        print(f"[!] save analysis error: {e}")


def get_analysis_by_id(aid):
    try:
        db = get_db()
        row = db.execute(
            "SELECT result_json FROM analyses WHERE id=?", (aid,)
        ).fetchone()
        if row:
            return json.loads(row['result_json'])
    except Exception as e:
        print(f"[!] get analysis error: {e}")
    return None


def get_stats():
    z = {'total_analyzed': 0, 'phishing_detected': 0, 'legitimate': 0,
         'high_risk': 0, 'suspicious_urls': 0, 'spoofed_senders': 0,
         'malicious_attachments': 0, 'social_engineering': 0}
    try:
        db = get_db()
        z['total_analyzed'] = db.execute(
            "SELECT COUNT(*) FROM analyses").fetchone()[0]
        z['phishing_detected'] = db.execute(
            "SELECT COUNT(*) FROM analyses WHERE verdict='Phishing'"
        ).fetchone()[0]
        z['legitimate'] = db.execute(
            "SELECT COUNT(*) FROM analyses WHERE verdict='Legitimate'"
        ).fetchone()[0]
        z['high_risk'] = db.execute(
            "SELECT COUNT(*) FROM analyses "
            "WHERE risk_level IN ('high','critical')"
        ).fetchone()[0]
        z['social_engineering'] = z['phishing_detected']
    except Exception:
        pass
    return z


def get_recent(limit=10):
    try:
        db = get_db()
        rows = db.execute(
            "SELECT id,timestamp,subject,sender,verdict,confidence,"
            "risk_level,case_id,source FROM analyses "
            "ORDER BY timestamp DESC LIMIT ?", (limit,)
        ).fetchall()
        cols = ['id', 'timestamp', 'subject', 'sender', 'verdict',
                'confidence', 'risk_level', 'case_id', 'source']
        return [dict(zip(cols, row)) for row in rows]
    except Exception:
        return []


# ══════════════════════════════════════════════════════════
#  FORENSIC PIPELINE  (6 stages, full audit at each stage)
# ══════════════════════════════════════════════════════════

def run_pipeline(email_text, case_id='', examiner='Analyst', source='text'):
    aid = str(uuid.uuid4())[:8].upper()
    ts = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    cid = case_id or f'CASE-{datetime.now().strftime("%Y%m%d")}-{aid}'

    result = {
        'id': aid, 'timestamp': ts, 'case_id': cid, 'examiner': examiner,
        'source': source, 'subject': 'N/A', 'sender': 'N/A',
        'recipient': 'N/A', 'date': 'N/A', 'verdict': 'Unknown',
        'confidence': 0, 'risk_level': 'low', 'sha256': '', 'md5': '',
        'risk_scores': {}, 'iocs': [], 'phishing_indicators': [],
        'urls': [], 'keywords': [], 'spf': 'N/A', 'dkim': 'N/A',
        'dmarc': 'N/A', 'sentiment': 'Neutral', 'sentiment_score': 0,
        'urgency': 'Low', 'manipulation_score': 0
    }

    # ──────────────────────────────────────────────────────
    #  Initialize Chain of Custody (hashes raw evidence)
    # ──────────────────────────────────────────────────────
    evidence_hashes = audit_logger.init_chain_of_custody(
        aid, cid, examiner, email_text
    )
    result['sha256'] = evidence_hashes['sha256']
    result['md5'] = evidence_hashes['md5']

    save_audit_entry('COC_INIT',
                     f'Chain of custody created for {aid}. '
                     f'MD5={evidence_hashes["md5"][:16]}… '
                     f'SHA256={evidence_hashes["sha256"][:16]}…',
                     examiner, cid, evidence_hashes['sha256'])

    # ──────────────────────────────────────────────────────
    #  STAGE 1  —  Evidence Acquisition
    # ──────────────────────────────────────────────────────
    print(f"[{aid}] Stage 1: Acquisition")
    acq_output = {}
    try:
        acq_output = acquisition.acquire(email_text, aid)
        result['sha256'] = acq_output.get('sha256', result['sha256'])
        result['md5'] = acq_output.get('md5', result['md5'])
    except Exception as e:
        print(f"  [!] Acquisition error: {e}")
        acq_output = {'error': str(e)}

    stage1 = audit_logger.log_stage(
        analysis_id=aid, stage_num=1, stage_name='ACQUISITION',
        evidence_data=email_text,
        stage_output=json.dumps(acq_output, default=str),
        examiner=examiner, case_id=cid,
        details='Evidence acquired, hashed, original preserved, '
                'working copy created'
    )
    save_audit_entry('ACQUISITION',
                     f'Evidence acquired | Integrity='
                     f'{stage1["stage_record"]["integrity_status"]}',
                     examiner, cid, result['sha256'])

    # ──────────────────────────────────────────────────────
    #  STAGE 2  —  Feature Extraction
    # ──────────────────────────────────────────────────────
    print(f"[{aid}] Stage 2: Feature Extraction")
    features = {}
    try:
        features = extractor.extract(email_text)
        result['subject'] = features.get('subject', 'N/A')
        result['sender'] = features.get('sender', 'N/A')
        result['recipient'] = features.get('recipient', 'N/A')
        result['date'] = features.get('date', 'N/A')
        result['urls'] = features.get('urls', [])
        result['sentiment'] = features.get('sentiment', 'Neutral')
        result['sentiment_score'] = features.get('sentiment_score', 0)
        result['urgency'] = features.get('urgency', 'Low')
        result['keywords'] = features.get('suspicious_keywords', [])
        result['spf'] = features.get('spf', 'N/A')
        result['dkim'] = features.get('dkim', 'N/A')
        result['dmarc'] = features.get('dmarc', 'N/A')
    except Exception as e:
        print(f"  [!] Feature extraction error: {e}")
        features = {'error': str(e)}

    stage2 = audit_logger.log_stage(
        analysis_id=aid, stage_num=2, stage_name='FEATURE_EXTRACTION',
        evidence_data=email_text,
        stage_output=json.dumps(features, default=str),
        examiner=examiner, case_id=cid,
        details='Header parsing, NLP sentiment, URL extraction, '
                'keyword scanning'
    )
    save_audit_entry('FEATURE_EXTRACTION',
                     f'Features extracted ({len(features)} fields) | '
                     f'Integrity={stage2["stage_record"]["integrity_status"]}',
                     examiner, cid, result['sha256'])

    # ──────────────────────────────────────────────────────
    #  STAGE 3  —  ML Classification
    # ──────────────────────────────────────────────────────
    print(f"[{aid}] Stage 3: Classification")
    cls_output = {}
    try:
        cls_output = classifier.classify(email_text)
        result['verdict'] = cls_output.get('verdict', 'Unknown')
        result['confidence'] = cls_output.get('confidence', 0)
    except Exception as e:
        print(f"  [!] Classification error: {e}")
        cls_output = {'error': str(e)}

    stage3 = audit_logger.log_stage(
        analysis_id=aid, stage_num=3, stage_name='CLASSIFICATION',
        evidence_data=email_text,
        stage_output=json.dumps(cls_output, default=str),
        examiner=examiner, case_id=cid,
        details=f'Verdict={result["verdict"]} '
                f'Confidence={result["confidence"]}% '
                f'Method={cls_output.get("method", "unknown")}'
    )
    save_audit_entry('CLASSIFICATION',
                     f'{result["verdict"]} ({result["confidence"]}%) | '
                     f'Integrity={stage3["stage_record"]["integrity_status"]}',
                     examiner, cid, result['sha256'])

    # ──────────────────────────────────────────────────────
    #  STAGE 4  —  Indicator Analysis
    # ──────────────────────────────────────────────────────
    print(f"[{aid}] Stage 4: IOC Analysis")
    ioc_output = {}
    try:
        ioc_output = indicator_analyzer.analyze(email_text, features)
        result['iocs'] = ioc_output.get('iocs', [])
        result['phishing_indicators'] = ioc_output.get(
            'phishing_indicators', [])
        result['risk_scores'] = ioc_output.get('risk_scores', {})
        result['risk_level'] = ioc_output.get('risk_level', 'low')
        result['manipulation_score'] = ioc_output.get(
            'manipulation_score', 0)
    except Exception as e:
        print(f"  [!] IOC analysis error: {e}")
        ioc_output = {'error': str(e)}

    stage4 = audit_logger.log_stage(
        analysis_id=aid, stage_num=4, stage_name='IOC_ANALYSIS',
        evidence_data=email_text,
        stage_output=json.dumps(ioc_output, default=str),
        examiner=examiner, case_id=cid,
        details=f'IOCs={len(result["iocs"])} '
                f'Indicators={len(result["phishing_indicators"])} '
                f'Risk={result["risk_level"]}'
    )
    save_audit_entry('IOC_ANALYSIS',
                     f'{len(result["iocs"])} IOCs, '
                     f'risk={result["risk_level"]} | '
                     f'Integrity={stage4["stage_record"]["integrity_status"]}',
                     examiner, cid, result['sha256'])


    # ──────────────────────────────────────────────────────
    #  STAGE 5  —  Report Generation (JSON + PDF)
    # ──────────────────────────────────────────────────────
    print(f"[{aid}] Stage 5: Report Generation")
    report_path = ''
    try:
        # JSON report
        report_path = report_generator.generate(result)

        # PDF report (with chain-of-custody data)
        coc_data = audit_logger.get_chain_of_custody(aid)
        report_generator.generate_pdf(result, coc_data=coc_data)

    except Exception as e:
        print(f"  [!] Report error: {e}")
        import traceback
        traceback.print_exc()


    # ──────────────────────────────────────────────────────
    #  STAGE 6  —  Audit Finalization
    # ──────────────────────────────────────────────────────
    print(f"[{aid}] Stage 6: Audit Finalization")

    # One last integrity verification
    final_ok, final_report = audit_logger.verify_evidence(
        aid, email_text
    )
    result['evidence_integrity'] = 'VERIFIED' if final_ok else 'TAMPER_DETECTED'

    # Close out the chain of custody
    audit_logger.finalize(aid, examiner, cid, result)

    save_audit_entry('AUDIT_FINALIZED',
                     f'Analysis {aid} complete. '
                     f'Verdict={result["verdict"]} '
                     f'({result["confidence"]}%). '
                     f'Evidence integrity={result["evidence_integrity"]}. '
                     f'6/6 stages recorded.',
                     examiner, cid, result['sha256'])

    # ── Save to database ──
    save_analysis(result)

    print(f"[{aid}] DONE — {result['verdict']} ({result['confidence']}%) "
          f"| integrity={result['evidence_integrity']}\n")

    return result


# ── Routes ───────────────────────────────────────────────

@app.route('/')
def index():
    _init_modules()  # Ensure modules are loaded
    return render_template('index.html',
                           stats=get_stats(),
                           recent_analyses=get_recent(10))


@app.route('/upload')
def upload():
    return render_template('upload.html')


@app.route('/analyze', methods=['POST'])
def analyze():
    _init_modules()  # Ensure modules are loaded
    
    email_text = ''
    source = 'text'
    method = request.form.get('method', 'text')
    case_id = request.form.get('case_id', '')
    examiner = request.form.get('examiner', 'Analyst')

    try:
        if method == 'file':
            if 'email_file' not in request.files:
                flash('No file uploaded.', 'error')
                return redirect(url_for('upload'))
            f = request.files['email_file']
            if f.filename == '':
                flash('No file selected.', 'error')
                return redirect(url_for('upload'))
            if f and allowed_file(f.filename):
                fname = secure_filename(f.filename)
                fpath = os.path.join(UPLOAD_DIR, fname)
                f.save(fpath)
                with open(fpath, 'r', encoding='utf-8', errors='ignore') as fh:
                    email_text = fh.read()
                source = f'file:{fname}'
            else:
                flash('Invalid file type.', 'error')
                return redirect(url_for('upload'))

        elif method == 'text':
            email_text = request.form.get('email_text', '').strip()
            source = 'text_paste'

        elif method == 'headers':
            headers = request.form.get('email_headers', '').strip()
            body = request.form.get('email_body', '').strip()
            email_text = headers + '\n\n' + body
            source = 'raw_headers'

        if not email_text or len(email_text) < 10:
            flash('Email content too short or empty.', 'error')
            return redirect(url_for('upload'))

        result = run_pipeline(email_text, case_id, examiner, source)
        flash(f'Analysis complete — {result["verdict"]} '
              f'({result["confidence"]}%)', 'success')
        return redirect(url_for('results', analysis_id=result['id']))

    except Exception as e:
        print(f"[!] analyze error: {e}")
        import traceback
        traceback.print_exc()
        flash(f'Analysis failed: {e}', 'error')
        return redirect(url_for('upload'))


@app.route('/results/<analysis_id>')
def results(analysis_id):
    result = get_analysis_by_id(analysis_id)
    if not result:
        flash('Analysis not found.', 'error')
        return redirect(url_for('history'))
    return render_template('results.html', result=result)


@app.route('/history')
def history():
    try:
        db = get_db()
        q = ("SELECT id,timestamp,subject,sender,verdict,confidence,"
             "risk_level,case_id,source FROM analyses WHERE 1=1")
        p = []
        v = request.args.get('verdict', '')
        r = request.args.get('risk_level', '')
        if v:
            q += " AND verdict=?"
            p.append(v)
        if r:
            q += " AND risk_level=?"
            p.append(r)
        q += " ORDER BY timestamp DESC"
        rows = db.execute(q, p).fetchall()
        cols = ['id', 'timestamp', 'subject', 'sender', 'verdict',
                'confidence', 'risk_level', 'case_id', 'source']
        analyses = [dict(zip(cols, row)) for row in rows]
    except Exception:
        analyses = []
    return render_template('history.html', analyses=analyses)


@app.route('/audit')
def audit_log():
    try:
        db = get_db()
        rows = db.execute(
            "SELECT timestamp,action,details,examiner,case_id,hash "
            "FROM audit_log ORDER BY timestamp DESC"
        ).fetchall()
        cols = ['timestamp', 'action', 'details', 'examiner',
                'case_id', 'hash']
        logs = [dict(zip(cols, row)) for row in rows]
    except Exception:
        logs = []
    return render_template('audit.html', audit_logs=logs)


@app.route('/export-audit')
def export_audit():
    try:
        db = get_db()
        rows = db.execute(
            "SELECT * FROM audit_log ORDER BY timestamp DESC"
        ).fetchall()
        cols = [d[0] for d in
                db.execute("SELECT * FROM audit_log LIMIT 0").description]
        data = [dict(zip(cols, row)) for row in rows]
        path = os.path.join(
            REPORTS_DIR,
            f'audit_{datetime.now().strftime("%Y%m%d_%H%M%S")}.json')
        with open(path, 'w') as f:
            json.dump({'exported': datetime.now().isoformat(),
                       'entries': len(data), 'audit_trail': data},
                      f, indent=2)
        return send_file(path, as_attachment=True)
    except Exception as e:
        flash(f'Export failed: {e}', 'error')
        return redirect(url_for('audit_log'))


@app.route('/download-report/<analysis_id>')
def download_report(analysis_id):
    path = os.path.join(REPORTS_DIR, f'report_{analysis_id}.json')
    if os.path.exists(path):
        return send_file(path, as_attachment=True,
                         download_name=f'forensic_report_{analysis_id}.json')
    result = get_analysis_by_id(analysis_id)
    if result:
        with open(path, 'w') as f:
            json.dump(result, f, indent=2, default=str)
        return send_file(path, as_attachment=True,
                         download_name=f'forensic_report_{analysis_id}.json')
    flash('Report not found.', 'error')
    return redirect(url_for('history'))


@app.route('/download-pdf/<analysis_id>')
def download_pdf(analysis_id):
    """Generate and download a PDF forensic report."""
    pdf_path = os.path.join(REPORTS_DIR, f'forensic_report_{analysis_id}.pdf')

    # If already generated, serve it
    if os.path.exists(pdf_path):
        return send_file(pdf_path, as_attachment=True,
                         download_name=f'forensic_report_{analysis_id}.pdf')

    # Otherwise generate from stored result
    result = get_analysis_by_id(analysis_id)
    if not result:
        flash('Analysis not found.', 'error')
        return redirect(url_for('history'))

    # Load chain-of-custody data if available
    coc_data = audit_logger.get_chain_of_custody(analysis_id)

    try:
        pdf_path = report_generator.generate_pdf(
            result, coc_data=coc_data)
        return send_file(pdf_path, as_attachment=True,
                         download_name=f'forensic_report_{analysis_id}.pdf')
    except Exception as e:
        print(f"[!] PDF generation error: {e}")
        import traceback
        traceback.print_exc()
        flash(f'PDF generation failed: {e}', 'error')
        return redirect(url_for('results', analysis_id=analysis_id))
    

@app.route('/visualizations')
def visualizations():
    """Display model training visualizations."""
    vis_dir = 'visualizations'
    images = []
    descriptions = {
        'roc_auc_curves.png': {
            'title': 'ROC-AUC Curves',
            'desc': 'Receiver Operating Characteristic curves showing the trade-off between true positive rate and false positive rate for each model and the ensemble. Higher AUC indicates better classification performance.'
        },
        'confusion_matrices.png': {
            'title': 'Confusion Matrices (All Models)',
            'desc': 'Side-by-side confusion matrices for Naive Bayes, Random Forest, URL Heuristic, and the Ensemble model showing true/false positives and negatives.'
        },
        'confusion_matrix_ensemble.png': {
            'title': 'Ensemble Confusion Matrix',
            'desc': 'Detailed confusion matrix for the weighted ensemble classifier with absolute counts and percentages.'
        },
        'precision_recall_curves.png': {
            'title': 'Precision-Recall Curves',
            'desc': 'Precision vs. Recall curves for each model. Average Precision (AP) summarises the curve. Especially useful for imbalanced datasets.'
        },
        'feature_importance.png': {
            'title': 'Feature Importance (Random Forest)',
            'desc': 'Top structural features ranked by importance in the Random Forest classifier. Shows which email characteristics are most predictive of phishing.'
        },
        'model_comparison.png': {
            'title': 'Model Performance Comparison',
            'desc': 'Grouped bar chart comparing Accuracy, Precision, Recall, and F1-Score across all models including the ensemble.'
        },
        'dataset_distribution.png': {
            'title': 'Dataset Distribution',
            'desc': 'Class distribution of the training dataset showing the ratio of phishing to legitimate email samples.'
        },
        'ensemble_weights.png': {
            'title': 'Ensemble Weight Distribution',
            'desc': 'Breakdown of how each sub-model contributes to the final ensemble prediction through weighted averaging.'
        },
        'classification_heatmap.png': {
            'title': 'Classification Metrics Heatmap',
            'desc': 'Heatmap view of Accuracy, Precision, Recall, and F1-Score for every model, enabling quick visual comparison.'
        },
        'score_distribution.png': {
            'title': 'Score Distribution by Class',
            'desc': 'Histogram of ensemble phishing scores separated by actual class label. Shows model separation quality and the decision threshold.'
        },
    }

    if os.path.exists(vis_dir):
        for fname in sorted(os.listdir(vis_dir)):
            if fname.endswith('.png'):
                info = descriptions.get(fname, {
                    'title': fname.replace('_', ' ').replace('.png', '').title(),
                    'desc': ''
                })
                images.append({
                    'filename': fname,
                    'title': info['title'],
                    'description': info['desc']
                })

    return render_template('visualizations.html', images=images)


@app.route('/visualization/<filename>')
def serve_visualization(filename):
    """Serve a visualization image or download it."""
    from flask import send_from_directory
    vis_dir = os.path.join(os.getcwd(), 'visualizations')
    download = request.args.get('download', '0') == '1'
    return send_from_directory(vis_dir, filename,
                               as_attachment=download)


# ── Error Handlers ───────────────────────────────────────

@app.errorhandler(404)
def not_found(e):
    return render_template('404.html'), 404

@app.errorhandler(500)
def server_error(e):
    return render_template('500.html', error=str(e)), 500

@app.errorhandler(413)
def too_large(e):
    flash('File too large (max 25 MB).', 'error')
    return redirect(url_for('upload'))


@app.context_processor
def inject_now():
    return {'now': datetime.now()}


# ── Run ──────────────────────────────────────────────────
if __name__ == '__main__':
    port = int(os.environ.get('PORT', '5000'))
    debug = os.environ.get('FLASK_DEBUG') == '1'
    print(f"Email Forensics AI running at http://127.0.0.1:{port}")
    app.run(host='127.0.0.1', port=port, debug=debug)
