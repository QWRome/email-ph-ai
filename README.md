# Email Forensics AI

A local Flask prototype for exploring email phishing detection and basic forensic reporting. It combines a trained model ensemble with heuristic indicators and stores analysis history in SQLite.

> **Status: experimental.** This is not a production service or a validated forensic tool. Do not use its results as the sole basis for security or legal decisions. This is a demo prototype; test with sample/synthetic and non-sensitive emails only. On Vercel, temporary storage is ephemeral, so history will not persist across serverless cold starts or instances.

## What it does

- Accepts pasted email text, raw headers/body, and `.eml` or `.txt` uploads.
- Runs a six-step pipeline: evidence intake and hashing, feature extraction, classification, indicator analysis, report generation, and audit finalization.
- Uses a weighted classifier ensemble: Naive Bayes with TF-IDF, a Random Forest over structural features, and URL heuristics.
- Extracts basic email headers, URLs, IP addresses, suspicious phrases, and SPF/DKIM/DMARC results present in `Authentication-Results` headers.
- Produces JSON and PDF reports, a local audit trail, and model-visualization pages.

The URL and phishing-indicator checks are heuristic; the application does not query live domain reputation or threat-intelligence services. Sentiment analysis uses NLTK VADER when its lexicon is installed.

## Languages and tools

### Languages

- **Python** — Flask application, forensic pipeline, classifier, and model-training scripts.
- **HTML and Jinja** — Server-rendered pages and templates.
- **CSS** — Responsive interface styling and dark/light themes.
- **JavaScript** — Browser-side tabs, theme/sidebar controls, upload interactions, and chart modal.
- **JSON** — Configuration, analysis reports, audit exports, and model metadata.
  
### Main tools and libraries

| Area | Tools |
| --- | --- |
| Web application | Flask, Werkzeug, Flask-CORS, Jinja |
| Machine learning | scikit-learn (Naive Bayes, Random Forest, TF-IDF), joblib |
| Email and text analysis | Python `email` package, NLTK VADER, regular expressions |
| Data and numerical processing | pandas, NumPy |
| Reports and charts | ReportLab (PDF), Matplotlib, Seaborn |
| Persistence and evidence | SQLite, Python `hashlib` (MD5, SHA-1, SHA-256), local filesystem |
| UI assets | Font Awesome, Inter and JetBrains Mono web fonts |
| Runtime | Python 3.11+ and pip; Node.js is not required to run the Flask application |

The complete Python dependency list is in [`requirements.txt`](./requirements.txt). The checked-in `package.json` contains convenience scripts and deployment metadata; it is not needed for the Python app's local setup.

## Requirements

- Python 3.11 or newer
- pip
- The five active model files in `models/` (included in the project)

Node.js is not needed to run the Flask app.

## Run locally (Windows PowerShell)

From the project directory:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python download_nltk.py
python app.py
```

Open <http://127.0.0.1:5000>. The server binds to localhost by default. Set `PORT` to change the port, or set `FLASK_DEBUG=1` to enable Flask debug mode during local development.

NLTK downloads are used for sentiment analysis. If that download is unavailable, the classifier can still run, but sentiment analysis may fall back to neutral.

## Validation status

The local server, dashboard, upload page, email analysis, and JSON/PDF downloads were exercised successfully. A hand-written suspicious email with failing SPF/DKIM/DMARC headers, urgent language, a password request, and an IP-based URL initially scored 0.3945 and was classified **Legitimate** with the old 0.50 threshold. After lowering the ensemble threshold to 0.39, that regression case is classified as Phishing.

On a fresh retraining split of 3,727 held-out samples, threshold 0.39 yielded 95.87% accuracy, 92.91% precision, and 96.85% recall (108 false positives and 46 false negatives). At 0.50, the same split yielded 93.78% accuracy, 98.12% precision, and 85.77% recall (24 false positives and 208 false negatives). The selected threshold favors catching more phishing at the cost of more false alarms. These are dataset-specific test results, not a guarantee of real-world performance; review flagged messages and do not rely on this prototype for investigations.

The UI's confidence is the model's phishing score when it predicts Phishing, so a phishing verdict can display a score below 50% with the recall-oriented 0.39 decision threshold.

## Retraining the models

The training dataset is not included in the repository. Obtain the dataset and put it at `dataset/phishing_email.csv`, then run:

```powershell
python setup_dataset.py
python train_model.py
```

`setup_dataset.py` checks the source CSV and prints its columns and label counts; it does not create a cleaned dataset. `train_model.py` trains the ensemble and writes model files under `models/` and evaluation charts under `visualizations/`. Retraining replaces the existing model files.

## Main pages and routes

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/` | Dashboard |
| GET | `/health` | Basic application health response |
| GET | `/upload` | Email input methods |
| POST | `/analyze` | Run an analysis |
| GET | `/results/<analysis_id>` | View a result |
| GET | `/history` | Browse saved analyses |
| GET | `/audit` | View the local audit log |
| GET | `/export-audit` | Download the audit log as JSON |
| GET | `/download-report/<analysis_id>` | Download a JSON report |
| GET | `/download-pdf/<analysis_id>` | Download a PDF report |
| GET | `/visualizations` | View model charts |

## Local data and privacy

The app writes uploaded files, evidence copies, audit logs, reports, and the SQLite database to local project directories. These may contain sensitive email content or investigation details. They are excluded from Git by `.gitignore`; review that file before publishing and do not force-add generated evidence or case data.

The app has no user authentication or access controls and enables permissive CORS. Do not expose it to the public internet or use it to process real confidential email without adding appropriate security and storage controls.

## Forensic limitations

Uploaded files are decoded as text before analysis and hashing, so the recorded hash is for the resulting text, not necessarily the exact original file bytes. The local audit and chain-of-custody files are not tamper-proof, and the application has not been independently validated against forensic standards. Generated reports are not certified as court-admissible evidence.

## Deployment

On Vercel, the app routes SQLite and filesystem storage to temporary paths (`/tmp`). This storage is **ephemeral**: analysis history and uploaded files are not durable and will not persist across serverless cold starts or instances. Treat the deployment as a public demo and use sample/synthetic, non-sensitive emails only. The current app's local SQLite and filesystem storage are not durable in serverless environments.

## License

MIT. See [LICENSE](./LICENSE).
