"""
train_model.py
──────────────

Email Forensics AI - Ensemble Model Training
PRIMARY:   Naive Bayes + TF-IDF (text classification)
SECONDARY: Random Forest on extracted structural features.
SUPPORT:   URL pattern heuristic scoring (no training needed)

USAGE:  python train_model.py
  (run setup_dataset.py first)
"""

"""
Email Forensics AI - Ensemble Model Training + Visualization

Generates:
  • Trained models (NB, RF, ensemble config)
  • ROC-AUC curves (per-model + ensemble)
  • Confusion matrices (per-model + ensemble)
  • Precision-Recall curves
  • Feature importance (RF top 15)
  • Model comparison bar chart
  • Dataset distribution
  • Classification report heatmap
  • Ensemble weight pie chart

All PNGs saved to  visualizations/
"""

import os
import re
import warnings
import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.naive_bayes import MultinomialNB
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    classification_report, accuracy_score, confusion_matrix,
    roc_curve, auc, precision_recall_curve, average_precision_score,
    f1_score, precision_score, recall_score
)
import joblib

import matplotlib
matplotlib.use('Agg')  # non-interactive backend
import matplotlib.pyplot as plt
import matplotlib.ticker as mticker
import seaborn as sns

warnings.filterwarnings('ignore')

DATASET_PATH = os.path.join('dataset', 'phishing_email.csv')
MODEL_DIR = 'models'
VIS_DIR = 'visualizations'
DECISION_THRESHOLD = 0.39

# ── Colour palette ───────────────────────────────────────
NAVY      = '#0a0e17'
DARK_BG   = '#111827'
CARD_BG   = '#1a2332'
BLUE      = '#3b82f6'
CYAN      = '#06b6d4'
GREEN     = '#22c55e'
RED       = '#ef4444'
ORANGE    = '#f97316'
PURPLE    = '#a855f7'
YELLOW    = '#eab308'
GREY      = '#94a3b8'
WHITE     = '#e2e8f0'

# Apply global dark style
plt.rcParams.update({
    'figure.facecolor': DARK_BG,
    'axes.facecolor': CARD_BG,
    'axes.edgecolor': GREY,
    'axes.labelcolor': WHITE,
    'text.color': WHITE,
    'xtick.color': GREY,
    'ytick.color': GREY,
    'grid.color': '#2a3a50',
    'grid.alpha': 0.5,
    'font.family': 'sans-serif',
    'font.size': 11,
    'axes.titlesize': 14,
    'axes.titleweight': 'bold',
    'figure.titlesize': 16,
    'figure.titleweight': 'bold',
    'legend.facecolor': CARD_BG,
    'legend.edgecolor': GREY,
    'legend.fontsize': 9,
})


# ── Keywords (same as module3) ───────────────────────────

URGENCY_WORDS = [
    'urgent', 'immediately', 'asap', 'right away', 'act now',
    'expire', 'deadline', 'suspend', 'terminate', 'locked',
    'limited time', 'within 24 hours', 'action required',
    'as soon as possible', 'hurry', 'quick', 'fast'
]
CREDENTIAL_WORDS = [
    'password', 'login', 'credential', 'username', 'verify',
    'social security', 'ssn', 'credit card', 'bank account',
    'pin', 'routing number', 'account number', 'identity',
    'confirm your', 'update your', 'reset your'
]
THREAT_WORDS = [
    'unauthorized', 'compromised', 'locked', 'disabled',
    'fraud', 'illegal', 'violation', 'terminated', 'blocked',
    'restricted', 'security alert', 'unusual activity',
    'suspicious', 'breach'
]
LURE_WORDS = [
    'winner', 'congratulations', 'prize', 'lottery',
    'inheritance', 'million', 'free gift', 'selected',
    'exclusive', 'offer', 'guaranteed', 'claim', 'reward'
]
BRAND_WORDS = [
    'paypal', 'microsoft', 'apple', 'google', 'amazon',
    'netflix', 'facebook', 'instagram', 'wells fargo',
    'chase', 'bank of america', 'irs', 'fedex', 'dhl',
    'whatsapp', 'linkedin', 'dropbox', 'office 365'
]
SUSPICIOUS_TLDS = ['.xyz', '.tk', '.ml', '.ga', '.cf', '.top', '.buzz',
                   '.club', '.info', '.click', '.link', '.work', '.gq']
URL_SHORTENERS = ['bit.ly', 'tinyurl', 'goo.gl', 't.co', 'ow.ly',
                  'is.gd', 'buff.ly', 'rebrand.ly', 'cutt.ly']


# ══════════════════════════════════════════════════════════
#  FEATURE EXTRACTION
# ══════════════════════════════════════════════════════════

def extract_structural_features(text):
    text_lower = text.lower()
    words = text.split()
    f = {}

    f['word_count'] = len(words)
    f['char_count'] = len(text)
    f['avg_word_length'] = np.mean([len(w) for w in words]) if words else 0
    f['exclamation_count'] = text.count('!')
    f['question_count'] = text.count('?')
    f['dollar_count'] = text.count('$')
    f['ellipsis_count'] = text.count('...')

    total = max(len(text), 1)
    special = sum(1 for c in text if not c.isalnum() and not c.isspace())
    f['special_char_ratio'] = round(special / total, 4)

    upper = sum(1 for c in text if c.isupper())
    alpha = max(sum(1 for c in text if c.isalpha()), 1)
    f['uppercase_ratio'] = round(upper / alpha, 4)

    urls = re.findall(r'https?://[^\s<>"\')\]]+', text)
    f['url_count'] = len(urls)
    f['ip_url_count'] = len([u for u in urls if re.search(r'https?://\d+\.\d+\.\d+\.\d+', u)])
    f['shortener_url_count'] = len([u for u in urls if any(s in u.lower() for s in URL_SHORTENERS)])
    f['long_url_count'] = len([u for u in urls if len(u) > 75])
    f['suspicious_tld_url_count'] = len([u for u in urls if any(u.lower().endswith(t) or t+'/' in u.lower() for t in SUSPICIOUS_TLDS)])
    f['total_suspicious_urls'] = f['ip_url_count'] + f['shortener_url_count'] + f['long_url_count'] + f['suspicious_tld_url_count']

    f['urgency_count'] = sum(1 for w in URGENCY_WORDS if w in text_lower)
    f['credential_count'] = sum(1 for w in CREDENTIAL_WORDS if w in text_lower)
    f['threat_count'] = sum(1 for w in THREAT_WORDS if w in text_lower)
    f['lure_count'] = sum(1 for w in LURE_WORDS if w in text_lower)
    f['brand_count'] = sum(1 for w in BRAND_WORDS if w in text_lower)
    f['total_phishing_keywords'] = f['urgency_count'] + f['credential_count'] + f['threat_count'] + f['lure_count']

    f['has_html'] = 1 if any(tag in text_lower for tag in ['<html', '<a href', '<img', '<div']) else 0
    f['has_subject'] = 1 if 'subject:' in text_lower else 0
    f['has_from'] = 1 if 'from:' in text_lower else 0
    f['has_reply_to'] = 1 if 'reply-to:' in text_lower else 0

    from_m = re.search(r'from:.*?([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+)', text_lower)
    reply_m = re.search(r'reply-to:.*?([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+)', text_lower)
    f['reply_to_mismatch'] = 1 if (from_m and reply_m and from_m.group(1) != reply_m.group(1)) else 0

    f['email_address_count'] = len(set(re.findall(r'[\w.+-]+@[\w-]+\.[\w.-]+', text)))
    f['ip_address_count'] = len(set(re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', text)))

    action = ['click here', 'click below', 'click the link', 'open the attachment', 'download', 'sign in', 'log in', 'update now']
    f['action_phrase_count'] = sum(1 for p in action if p in text_lower)

    generic = ['dear customer', 'dear user', 'dear member', 'dear account holder', 'dear sir', 'dear madam', 'valued customer', 'dear valued']
    f['generic_greeting'] = 1 if any(g in text_lower for g in generic) else 0

    return f


def compute_url_heuristic_score(text):
    urls = re.findall(r'https?://[^\s<>"\')\]]+', text)
    if not urls:
        return 0.1
    total_score = 0
    max_single = 0
    for url in urls:
        ul = url.lower()
        score = 0
        if re.search(r'https?://\d+\.\d+\.\d+\.\d+', url): score += 0.35
        if any(s in ul for s in URL_SHORTENERS): score += 0.25
        if any(ul.endswith(t) or t+'/' in ul for t in SUSPICIOUS_TLDS): score += 0.20
        if len(url) > 100: score += 0.15
        elif len(url) > 75: score += 0.08
        try:
            from urllib.parse import urlparse
            h = urlparse(url).hostname or ''
            if h.count('.') >= 3: score += 0.20
            elif h.count('.') >= 2: score += 0.08
        except: pass
        if '@' in url: score += 0.30
        hx = url.count('%')
        if hx > 3: score += 0.15
        elif hx > 0: score += 0.05
        for b in BRAND_WORDS:
            if b in ul:
                try:
                    from urllib.parse import urlparse
                    d = urlparse(url).hostname or ''
                    if b not in d: score += 0.25
                except: score += 0.15
        score = min(score, 1.0)
        total_score += score
        max_single = max(max_single, score)
    avg = total_score / len(urls)
    combined = 0.6 * max_single + 0.4 * avg
    if len(urls) > 5: combined += 0.1
    elif len(urls) > 3: combined += 0.05
    return min(round(combined, 4), 1.0)


# ══════════════════════════════════════════════════════════
#  VISUALIZATION FUNCTIONS
# ══════════════════════════════════════════════════════════

def save_fig(fig, name):
    path = os.path.join(VIS_DIR, name)
    fig.savefig(path, dpi=200, bbox_inches='tight',
                facecolor=fig.get_facecolor(), edgecolor='none')
    plt.close(fig)
    print(f"       [+] {name}")
    return path


def plot_roc_curves(y_test, nb_proba, rf_proba, url_proba,
                    ensemble_proba, weights):
    """ROC-AUC curves for all models on one plot."""
    fig, ax = plt.subplots(figsize=(8, 6.5))

    models = [
        (f'Naive Bayes (w={weights["naive_bayes"]})',
         nb_proba, BLUE),
        (f'Random Forest (w={weights["random_forest"]})',
         rf_proba, GREEN),
        (f'URL Heuristic (w={weights["url_heuristic"]})',
         url_proba, ORANGE),
        ('Ensemble (weighted)', ensemble_proba, CYAN),
    ]

    for name, proba, color in models:
        fpr, tpr, _ = roc_curve(y_test, proba)
        roc_auc = auc(fpr, tpr)
        ax.plot(fpr, tpr, color=color, lw=2.5,
                label=f'{name}  (AUC = {roc_auc:.4f})')

    ax.plot([0, 1], [0, 1], 'w--', lw=1, alpha=0.3,
            label='Random Baseline')
    ax.set_xlabel('False Positive Rate', fontsize=12)
    ax.set_ylabel('True Positive Rate', fontsize=12)
    ax.set_title('ROC-AUC Curves — All Models', fontsize=14, pad=15)
    ax.legend(loc='lower right', framealpha=0.9)
    ax.set_xlim([-0.02, 1.02])
    ax.set_ylim([-0.02, 1.02])
    ax.grid(True, alpha=0.3)

    return save_fig(fig, 'roc_auc_curves.png')


def plot_confusion_matrices(y_test, nb_pred, rf_pred, url_pred,
                            ensemble_pred):
    """2×2 grid of confusion matrices."""
    fig, axes = plt.subplots(2, 2, figsize=(12, 10))
    fig.suptitle('Confusion Matrices — All Models',
                 fontsize=16, fontweight='bold', y=0.98)

    labels = ['Legitimate', 'Phishing']
    models = [
        ('Naive Bayes + TF-IDF', nb_pred, axes[0, 0]),
        ('Random Forest (Features)', rf_pred, axes[0, 1]),
        ('URL Heuristic', url_pred, axes[1, 0]),
        ('Ensemble (Weighted)', ensemble_pred, axes[1, 1]),
    ]

    for title, pred, ax in models:
        cm = confusion_matrix(y_test, pred)
        sns.heatmap(cm, annot=True, fmt='d', cmap='Blues',
                    xticklabels=labels, yticklabels=labels,
                    ax=ax, cbar=False,
                    annot_kws={'size': 16, 'fontweight': 'bold'},
                    linewidths=1, linecolor=GREY)
        ax.set_title(title, fontsize=12, pad=10, color=WHITE)
        ax.set_ylabel('Actual', fontsize=10)
        ax.set_xlabel('Predicted', fontsize=10)
        ax.tick_params(colors=WHITE)

    plt.tight_layout(rect=[0, 0, 1, 0.95])
    return save_fig(fig, 'confusion_matrices.png')


def plot_single_confusion_matrix(y_test, ensemble_pred):
    """Large standalone confusion matrix for the ensemble."""
    fig, ax = plt.subplots(figsize=(7, 6))
    labels = ['Legitimate', 'Phishing']
    cm = confusion_matrix(y_test, ensemble_pred)

    sns.heatmap(cm, annot=True, fmt='d', cmap='Blues',
                xticklabels=labels, yticklabels=labels,
                ax=ax, cbar=True,
                annot_kws={'size': 22, 'fontweight': 'bold'},
                linewidths=2, linecolor=GREY)
    ax.set_title('Ensemble Model — Confusion Matrix',
                 fontsize=14, pad=15)
    ax.set_ylabel('Actual Label', fontsize=12)
    ax.set_xlabel('Predicted Label', fontsize=12)

    # Add percentages
    total = cm.sum()
    for i in range(2):
        for j in range(2):
            pct = cm[i][j] / total * 100
            ax.text(j + 0.5, i + 0.7, f'({pct:.1f}%)',
                    ha='center', va='center',
                    fontsize=10, color=WHITE, alpha=0.8)

    plt.tight_layout()
    return save_fig(fig, 'confusion_matrix_ensemble.png')


def plot_precision_recall_curves(y_test, nb_proba, rf_proba,
                                  url_proba, ensemble_proba):
    """Precision-Recall curves for all models."""
    fig, ax = plt.subplots(figsize=(8, 6.5))

    models = [
        ('Naive Bayes', nb_proba, BLUE),
        ('Random Forest', rf_proba, GREEN),
        ('URL Heuristic', url_proba, ORANGE),
        ('Ensemble', ensemble_proba, CYAN),
    ]

    for name, proba, color in models:
        precision, recall, _ = precision_recall_curve(y_test, proba)
        ap = average_precision_score(y_test, proba)
        ax.plot(recall, precision, color=color, lw=2.5,
                label=f'{name}  (AP = {ap:.4f})')

    ax.set_xlabel('Recall', fontsize=12)
    ax.set_ylabel('Precision', fontsize=12)
    ax.set_title('Precision-Recall Curves — All Models',
                 fontsize=14, pad=15)
    ax.legend(loc='lower left', framealpha=0.9)
    ax.set_xlim([-0.02, 1.02])
    ax.set_ylim([-0.02, 1.05])
    ax.grid(True, alpha=0.3)

    plt.tight_layout()
    return save_fig(fig, 'precision_recall_curves.png')


def plot_feature_importance(rf_model, feature_names, top_n=15):
    """Horizontal bar chart of top RF feature importances."""
    importances = rf_model.feature_importances_
    idx = np.argsort(importances)[::-1][:top_n]

    names = [feature_names[i] for i in idx]
    values = [importances[i] for i in idx]

    # Reverse for horizontal bar (top at top)
    names = names[::-1]
    values = values[::-1]

    fig, ax = plt.subplots(figsize=(9, 7))

    colors = [BLUE if v < np.mean(values) else CYAN
              for v in values]
    bars = ax.barh(names, values, color=colors, edgecolor='none',
                   height=0.65)

    # Value labels
    for bar, val in zip(bars, values):
        ax.text(bar.get_width() + 0.002, bar.get_y() + bar.get_height()/2,
                f'{val:.4f}', va='center', fontsize=9, color=WHITE)

    ax.set_xlabel('Importance Score', fontsize=12)
    ax.set_title(f'Random Forest — Top {top_n} Feature Importances',
                 fontsize=14, pad=15)
    ax.grid(True, axis='x', alpha=0.3)
    ax.tick_params(axis='y', labelsize=9)

    plt.tight_layout()
    return save_fig(fig, 'feature_importance.png')


def plot_model_comparison(metrics):
    """Grouped bar chart comparing all models."""
    fig, ax = plt.subplots(figsize=(10, 6))

    model_names = list(metrics.keys())
    metric_names = ['Accuracy', 'Precision', 'Recall', 'F1-Score']
    colors = [BLUE, GREEN, ORANGE, PURPLE]

    x = np.arange(len(model_names))
    width = 0.18

    for i, (metric, color) in enumerate(zip(metric_names, colors)):
        vals = [metrics[m][metric] for m in model_names]
        bars = ax.bar(x + i * width, vals, width, label=metric,
                      color=color, edgecolor='none', alpha=0.9)
        # Value labels
        for bar, val in zip(bars, vals):
            ax.text(bar.get_x() + bar.get_width()/2, bar.get_height() + 0.008,
                    f'{val:.3f}', ha='center', va='bottom',
                    fontsize=7.5, color=WHITE, fontweight='bold')

    ax.set_ylabel('Score', fontsize=12)
    ax.set_title('Model Performance Comparison', fontsize=14, pad=15)
    ax.set_xticks(x + width * 1.5)
    ax.set_xticklabels(model_names, fontsize=10)
    ax.legend(loc='lower right', framealpha=0.9)
    ax.set_ylim([0, 1.12])
    ax.grid(True, axis='y', alpha=0.3)
    ax.yaxis.set_major_formatter(mticker.FormatStrFormatter('%.2f'))

    plt.tight_layout()
    return save_fig(fig, 'model_comparison.png')


def plot_dataset_distribution(y):
    """Pie + bar chart showing class distribution."""
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11, 5))

    counts = [int((y == 0).sum()), int((y == 1).sum())]
    labels = ['Legitimate', 'Phishing']
    pie_colors = [GREEN, RED]

    # Pie chart
    wedges, texts, autotexts = ax1.pie(
        counts, labels=labels, colors=pie_colors, autopct='%1.1f%%',
        startangle=90, textprops={'color': WHITE, 'fontsize': 11},
        wedgeprops={'edgecolor': DARK_BG, 'linewidth': 2},
        pctdistance=0.75
    )
    for at in autotexts:
        at.set_fontweight('bold')
    ax1.set_title('Class Distribution', fontsize=13, pad=15)

    # Bar chart
    bars = ax2.bar(labels, counts, color=pie_colors,
                   edgecolor='none', width=0.5)
    for bar, count in zip(bars, counts):
        ax2.text(bar.get_x() + bar.get_width()/2, bar.get_height() + 20,
                 str(count), ha='center', fontsize=13,
                 fontweight='bold', color=WHITE)
    ax2.set_ylabel('Sample Count', fontsize=12)
    ax2.set_title('Samples per Class', fontsize=13, pad=15)
    ax2.grid(True, axis='y', alpha=0.3)

    fig.suptitle('Dataset Overview', fontsize=15,
                 fontweight='bold', y=1.02)
    plt.tight_layout()
    return save_fig(fig, 'dataset_distribution.png')


def plot_ensemble_weights(weights):
    """Donut chart of ensemble model weights."""
    fig, ax = plt.subplots(figsize=(7, 6))

    names = ['Naive Bayes\n+ TF-IDF', 'Random Forest\n+ Features',
             'URL Heuristic\nScoring']
    vals = [weights['naive_bayes'], weights['random_forest'],
            weights['url_heuristic']]
    colors = [BLUE, GREEN, ORANGE]

    wedges, texts, autotexts = ax.pie(
        vals, labels=names, colors=colors,
        autopct=lambda p: f'{p:.0f}%\n(w={p/100:.2f})',
        startangle=90, pctdistance=0.72,
        textprops={'color': WHITE, 'fontsize': 10},
        wedgeprops={'edgecolor': DARK_BG, 'linewidth': 3, 'width': 0.45}
    )
    for at in autotexts:
        at.set_fontweight('bold')
        at.set_fontsize(9)

    ax.set_title('Ensemble Model — Weight Distribution',
                 fontsize=14, pad=20)

    plt.tight_layout()
    return save_fig(fig, 'ensemble_weights.png')


def plot_classification_heatmap(y_test, nb_pred, rf_pred, url_pred,
                                 ensemble_pred):
    """Heatmap of classification metrics across all models."""
    fig, ax = plt.subplots(figsize=(9, 5))

    model_names = ['Naive Bayes', 'Random Forest',
                   'URL Heuristic', 'Ensemble']
    preds = [nb_pred, rf_pred, url_pred, ensemble_pred]
    metric_names = ['Accuracy', 'Precision', 'Recall', 'F1-Score']

    data = []
    for pred in preds:
        data.append([
            accuracy_score(y_test, pred),
            precision_score(y_test, pred, zero_division=0),
            recall_score(y_test, pred, zero_division=0),
            f1_score(y_test, pred, zero_division=0),
        ])

    df = pd.DataFrame(data, index=model_names, columns=metric_names)

    sns.heatmap(df, annot=True, fmt='.4f', cmap='YlGnBu',
                ax=ax, linewidths=2, linecolor=DARK_BG,
                annot_kws={'size': 13, 'fontweight': 'bold'},
                vmin=0, vmax=1, cbar_kws={'shrink': 0.8})

    ax.set_title('Classification Metrics Heatmap',
                 fontsize=14, pad=15, color=WHITE)
    ax.tick_params(colors=WHITE)
    ax.set_yticklabels(ax.get_yticklabels(), rotation=0)

    plt.tight_layout()
    return save_fig(fig, 'classification_heatmap.png')


def plot_score_distribution(y_test, ensemble_proba,
                            threshold=DECISION_THRESHOLD):
    """Histogram of ensemble scores split by actual class."""
    fig, ax = plt.subplots(figsize=(8, 5.5))

    legit_scores = ensemble_proba[y_test == 0]
    phish_scores = ensemble_proba[y_test == 1]

    ax.hist(legit_scores, bins=40, alpha=0.7, color=GREEN,
            label=f'Legitimate (n={len(legit_scores)})',
            edgecolor='none')
    ax.hist(phish_scores, bins=40, alpha=0.7, color=RED,
            label=f'Phishing (n={len(phish_scores)})',
            edgecolor='none')

    ax.axvline(x=threshold, color=YELLOW, linestyle='--', lw=2,
               label=f'Decision Threshold ({threshold:.2f})')

    ax.set_xlabel('Ensemble Phishing Score', fontsize=12)
    ax.set_ylabel('Count', fontsize=12)
    ax.set_title('Score Distribution by Actual Class',
                 fontsize=14, pad=15)
    ax.legend(loc='upper center', framealpha=0.9)
    ax.grid(True, axis='y', alpha=0.3)

    plt.tight_layout()
    return save_fig(fig, 'score_distribution.png')


# ══════════════════════════════════════════════════════════
#  MAIN TRAINING + VISUALIZATION
# ══════════════════════════════════════════════════════════

def train():
    print("=" * 60)
    print("  Email Forensics AI - Ensemble Training + Visualization")
    print("=" * 60)
    print()
    print("  PRIMARY:   Naive Bayes + TF-IDF")
    print("  SECONDARY: Random Forest on structural features")
    print("  SUPPORT:   URL heuristic scoring")
    print()
    print("=" * 60)

    os.makedirs(MODEL_DIR, exist_ok=True)
    os.makedirs(VIS_DIR, exist_ok=True)

    # ── Load ──────────────────────────────────────────────
    print("\n[1/8] Loading dataset...")
    df = pd.read_csv(DATASET_PATH)

    text_col = df.columns[0]
    label_col = df.columns[1]
    for col in df.columns:
        cl = col.strip().lower()
        if ('text' in cl or 'body' in cl or 'content' in cl) and 'type' not in cl:
            text_col = col
        if 'type' in cl or 'label' in cl or 'class' in cl:
            label_col = col

    print(f"       Text: '{text_col}' | Label: '{label_col}'")

    df = df.dropna(subset=[text_col, label_col])
    df[text_col] = df[text_col].astype(str)
    df['label'] = df[label_col].apply(
        lambda x: 1 if any(w in str(x).lower()
                           for w in ['phish', 'spam', 'malicious']) else 0
    )

    print(f"       Samples: {len(df)} | "
          f"Phishing: {df['label'].sum()} | "
          f"Legitimate: {len(df)-df['label'].sum()}")

    X_text = df[text_col]
    y = df['label']

    X_train_text, X_test_text, y_train, y_test = train_test_split(
        X_text, y, test_size=0.2, random_state=42, stratify=y
    )

    # ── Naive Bayes ───────────────────────────────────────
    print("\n[2/8] Training PRIMARY (Naive Bayes + TF-IDF)...")
    tfidf = TfidfVectorizer(max_features=5000, stop_words='english',
                            ngram_range=(1, 2), min_df=2, max_df=0.95,
                            sublinear_tf=True)
    X_train_tfidf = tfidf.fit_transform(X_train_text)
    X_test_tfidf = tfidf.transform(X_test_text)

    nb_model = MultinomialNB(alpha=0.1)
    nb_model.fit(X_train_tfidf, y_train)
    nb_pred = nb_model.predict(X_test_tfidf)
    nb_proba = nb_model.predict_proba(X_test_tfidf)[:, 1]
    nb_acc = accuracy_score(y_test, nb_pred)
    print(f"       Accuracy: {nb_acc:.4f}")

    # ── Random Forest ─────────────────────────────────────
    print("\n[3/8] Extracting structural features...")
    train_feats = [extract_structural_features(t) for t in X_train_text]
    test_feats = [extract_structural_features(t) for t in X_test_text]
    feature_names = sorted(train_feats[0].keys())
    X_train_rf = np.array([[f[k] for k in feature_names] for f in train_feats])
    X_test_rf = np.array([[f[k] for k in feature_names] for f in test_feats])
    print(f"       {len(feature_names)} features extracted")

    print("\n[4/8] Training SECONDARY (Random Forest)...")
    rf_model = RandomForestClassifier(
        n_estimators=200, max_depth=20, min_samples_split=5,
        min_samples_leaf=2, random_state=42, n_jobs=-1,
        class_weight='balanced'
    )
    rf_model.fit(X_train_rf, y_train)
    rf_pred = rf_model.predict(X_test_rf)
    rf_proba = rf_model.predict_proba(X_test_rf)[:, 1]
    rf_acc = accuracy_score(y_test, rf_pred)
    print(f"       Accuracy: {rf_acc:.4f}")

    # ── URL Heuristic ─────────────────────────────────────
    print("\n[5/8] Evaluating SUPPORT (URL heuristic)...")
    url_scores = np.array([compute_url_heuristic_score(t) for t in X_test_text])
    url_pred = (url_scores >= 0.3).astype(int)
    url_acc = accuracy_score(y_test, url_pred)
    print(f"       Accuracy: {url_acc:.4f}")

    # ── Ensemble ──────────────────────────────────────────
    print("\n[6/8] Computing ENSEMBLE...")
    W_NB, W_RF, W_URL = 0.45, 0.35, 0.20
    weights = {'naive_bayes': W_NB, 'random_forest': W_RF,
               'url_heuristic': W_URL}

    ensemble_proba = W_NB * nb_proba + W_RF * rf_proba + W_URL * url_scores
    ensemble_pred = (ensemble_proba >= DECISION_THRESHOLD).astype(int)
    ensemble_acc = accuracy_score(y_test, ensemble_pred)

    print(f"       Weights: NB={W_NB}, RF={W_RF}, URL={W_URL}")
    print(f"       Decision threshold: {DECISION_THRESHOLD:.2f}")
    print(f"       Ensemble Accuracy: {ensemble_acc:.4f}")
    print()
    print(classification_report(y_test, ensemble_pred,
                                target_names=['Legitimate', 'Phishing'],
                                digits=4))

    # ── Save Models ───────────────────────────────────────
    print("[7/8] Saving models...")
    joblib.dump(nb_model, os.path.join(MODEL_DIR, 'nb_classifier.pkl'))
    joblib.dump(tfidf, os.path.join(MODEL_DIR, 'tfidf_vectorizer.pkl'))
    joblib.dump(rf_model, os.path.join(MODEL_DIR, 'rf_classifier.pkl'))
    joblib.dump(feature_names, os.path.join(MODEL_DIR, 'rf_feature_names.pkl'))

    config = {
        'weights': weights, 'threshold': DECISION_THRESHOLD,
        'nb_accuracy': float(nb_acc), 'rf_accuracy': float(rf_acc),
        'url_accuracy': float(url_acc),
        'ensemble_accuracy': float(ensemble_acc),
        'feature_names': feature_names
    }
    joblib.dump(config, os.path.join(MODEL_DIR, 'ensemble_config.pkl'))
    print("       All models saved.")

    # ══════════════════════════════════════════════════════
    #  GENERATE VISUALIZATIONS
    # ══════════════════════════════════════════════════════
    print(f"\n[8/8] Generating visualizations -> {VIS_DIR}/")

    # Collect metrics for comparison chart
    metrics = {}
    for name, pred, label in [
        ('Naive Bayes', nb_pred, 'NB'),
        ('Random Forest', rf_pred, 'RF'),
        ('URL Heuristic', url_pred, 'URL'),
        ('Ensemble', ensemble_pred, 'ENS')
    ]:
        metrics[name] = {
            'Accuracy': accuracy_score(y_test, pred),
            'Precision': precision_score(y_test, pred, zero_division=0),
            'Recall': recall_score(y_test, pred, zero_division=0),
            'F1-Score': f1_score(y_test, pred, zero_division=0),
        }

    # Generate all plots
    plot_roc_curves(y_test, nb_proba, rf_proba, url_scores,
                    ensemble_proba, weights)
    plot_confusion_matrices(y_test, nb_pred, rf_pred, url_pred,
                            ensemble_pred)
    plot_single_confusion_matrix(y_test, ensemble_pred)
    plot_precision_recall_curves(y_test, nb_proba, rf_proba,
                                 url_scores, ensemble_proba)
    plot_feature_importance(rf_model, feature_names)
    plot_model_comparison(metrics)
    plot_dataset_distribution(y)
    plot_ensemble_weights(weights)
    plot_classification_heatmap(y_test, nb_pred, rf_pred,
                                url_pred, ensemble_pred)
    plot_score_distribution(y_test.values, ensemble_proba,
                            DECISION_THRESHOLD)

    # ── Summary ───────────────────────────────────────────
    print(f"\n{'='*60}")
    print(f"  TRAINING + VISUALIZATION COMPLETE")
    print(f"{'='*60}")
    print(f"  Naive Bayes (TF-IDF):     {nb_acc:.4f}")
    print(f"  Random Forest (features): {rf_acc:.4f}")
    print(f"  URL Heuristic:            {url_acc:.4f}")
    print(f"  ENSEMBLE:                 {ensemble_acc:.4f}")
    print(f"{'='*60}")
    print(f"  Visualizations saved to: {VIS_DIR}/")
    print(f"     - roc_auc_curves.png")
    print(f"     - confusion_matrices.png")
    print(f"     - confusion_matrix_ensemble.png")
    print(f"     - precision_recall_curves.png")
    print(f"     - feature_importance.png")
    print(f"     - model_comparison.png")
    print(f"     - dataset_distribution.png")
    print(f"     - ensemble_weights.png")
    print(f"     - classification_heatmap.png")
    print(f"     - score_distribution.png")
    print(f"{'='*60}\n")


if __name__ == '__main__':
    train()