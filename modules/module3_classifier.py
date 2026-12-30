"""
MODULE 3 - AI Phishing Classifier
───────────────────────────────────
• TF-IDF + Multinomial Naive Bayes  (primary)
• Random Forest on structural features  (secondary)
• Ensemble voting with confidence scoring
• Explainability (top contributing words / features)
"""

"""
Email Forensics AI - Ensemble Classifier
PRIMARY:   Naive Bayes + TF-IDF
SECONDARY: Random Forest on structural features
SUPPORT:   URL heuristic scoring.
"""

import os
import re
import numpy as np
import joblib
import config

MODEL_DIR = config.MODELS_DIR
DEFAULT_THRESHOLD = 0.39

# Same keyword lists used during training (must match train_model.py)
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

PHISHING_KEYWORDS_FALLBACK = [
    'urgent', 'verify', 'suspend', 'account', 'click here',
    'confirm', 'password', 'expire', 'immediately', 'unauthorized',
    'security alert', 'update your', 'bank', 'paypal', 'login',
    'credential', 'ssn', 'winner', 'congratulations', 'prize',
    'lottery', 'act now', 'limited time', 'compromised', 'reset'
]


class EmailClassifier:

    def __init__(self):
        self.nb_model = None
        self.tfidf = None
        self.rf_model = None
        self.rf_feature_names = None
        self.config = None
        self.ensemble_ready = False
        self._load_models()

    def _load_models(self):
        """Load all ensemble model components."""
        try:
            nb_path = os.path.join(MODEL_DIR, 'nb_classifier.pkl')
            tfidf_path = os.path.join(MODEL_DIR, 'tfidf_vectorizer.pkl')
            rf_path = os.path.join(MODEL_DIR, 'rf_classifier.pkl')
            feat_path = os.path.join(MODEL_DIR, 'rf_feature_names.pkl')
            config_path = os.path.join(MODEL_DIR, 'ensemble_config.pkl')

            if all(os.path.exists(p) for p in [nb_path, tfidf_path, rf_path, feat_path, config_path]):
                self.nb_model = joblib.load(nb_path)
                self.tfidf = joblib.load(tfidf_path)
                self.rf_model = joblib.load(rf_path)
                self.rf_feature_names = joblib.load(feat_path)
                self.config = joblib.load(config_path)
                self.ensemble_ready = True
                print("[+] Ensemble models loaded (NB + RF + URL heuristic)")
            else:
                # Try legacy single model
                legacy_model = os.path.join(MODEL_DIR, 'email_classifier.pkl')
                legacy_vec = os.path.join(MODEL_DIR, 'tfidf_vectorizer.pkl')
                if os.path.exists(legacy_model) and os.path.exists(legacy_vec):
                    self.nb_model = joblib.load(legacy_model)
                    self.tfidf = joblib.load(legacy_vec)
                    print("[+] Legacy single model loaded (no ensemble)")
                else:
                    print("[!] No models found — using keyword fallback")

        except Exception as e:
            print(f"[!] Model load error: {e}")

    def classify(self, email_text):
        """
        Classify email using the full ensemble or fallback.
        Returns dict with verdict, confidence, and model details.
        """
        if self.ensemble_ready:
            return self._ensemble_classify(email_text)
        elif self.nb_model and self.tfidf:
            return self._single_model_classify(email_text)
        else:
            return self._keyword_classify(email_text)

    # ── Ensemble Classification ──────────────────────────

    def _ensemble_classify(self, email_text):
        """Full ensemble: NB + RF + URL heuristic."""
        try:
            weights = self.config['weights']
            threshold = self.config.get('threshold', DEFAULT_THRESHOLD)

            # PRIMARY: Naive Bayes + TF-IDF
            X_tfidf = self.tfidf.transform([email_text])
            nb_proba = self.nb_model.predict_proba(X_tfidf)[0]
            nb_phishing_prob = float(nb_proba[1])

            # SECONDARY: Random Forest on structural features
            features = self._extract_structural_features(email_text)
            X_rf = np.array([[features[k] for k in self.rf_feature_names]])
            rf_proba = self.rf_model.predict_proba(X_rf)[0]
            rf_phishing_prob = float(rf_proba[1])

            # SUPPORT: URL heuristic scoring
            url_score = self._compute_url_heuristic(email_text)

            # Weighted ensemble
            w_nb = weights.get('naive_bayes', 0.45)
            w_rf = weights.get('random_forest', 0.35)
            w_url = weights.get('url_heuristic', 0.20)

            ensemble_score = (
                w_nb * nb_phishing_prob +
                w_rf * rf_phishing_prob +
                w_url * url_score
            )

            # Verdict
            if ensemble_score >= threshold:
                verdict = 'Phishing'
                confidence = round(ensemble_score * 100, 1)
            else:
                verdict = 'Legitimate'
                confidence = round((1 - ensemble_score) * 100, 1)

            # Clamp confidence
            confidence = max(1.0, min(99.9, confidence))

            return {
                'verdict': verdict,
                'confidence': confidence,
                'ensemble_score': round(ensemble_score, 4),
                'model_scores': {
                    'naive_bayes': round(nb_phishing_prob, 4),
                    'random_forest': round(rf_phishing_prob, 4),
                    'url_heuristic': round(url_score, 4)
                },
                'model_weights': {
                    'naive_bayes': w_nb,
                    'random_forest': w_rf,
                    'url_heuristic': w_url
                },
                'method': 'ensemble'
            }

        except Exception as e:
            print(f"[!] Ensemble classification error: {e}")
            import traceback; traceback.print_exc()
            return self._keyword_classify(email_text)

    # ── Single Model Fallback ────────────────────────────

    def _single_model_classify(self, email_text):
        """Fallback: single model classification."""
        try:
            X = self.tfidf.transform([email_text])
            pred = self.nb_model.predict(X)[0]
            proba = self.nb_model.predict_proba(X)[0]

            if pred == 1:
                verdict = 'Phishing'
                confidence = round(float(proba[1]) * 100, 1)
            else:
                verdict = 'Legitimate'
                confidence = round(float(proba[0]) * 100, 1)

            return {
                'verdict': verdict,
                'confidence': confidence,
                'method': 'single_model'
            }
        except Exception as e:
            print(f"[!] Single model error: {e}")
            return self._keyword_classify(email_text)

    # ── Keyword Fallback ─────────────────────────────────

    def _keyword_classify(self, email_text):
        """Last resort: keyword-based classification."""
        text_lower = email_text.lower()
        matches = sum(1 for kw in PHISHING_KEYWORDS_FALLBACK if kw in text_lower)

        if matches >= 5:
            return {'verdict': 'Phishing',
                    'confidence': min(95.0, 50.0 + matches * 5),
                    'method': 'keyword_fallback'}
        elif matches >= 3:
            return {'verdict': 'Phishing',
                    'confidence': min(80.0, 40.0 + matches * 5),
                    'method': 'keyword_fallback'}
        elif matches >= 1:
            return {'verdict': 'Legitimate',
                    'confidence': max(40.0, 65.0 - matches * 10),
                    'method': 'keyword_fallback'}
        else:
            return {'verdict': 'Legitimate',
                    'confidence': 85.0,
                    'method': 'keyword_fallback'}

    # ── Structural Feature Extraction ────────────────────

    def _extract_structural_features(self, text):
        """
        Extract the same structural features used during training.
        MUST produce the same features as train_model.extract_structural_features()
        """
        text_lower = text.lower()
        words = text.split()
        features = {}

        # Length features
        features['word_count'] = len(words)
        features['char_count'] = len(text)
        features['avg_word_length'] = np.mean([len(w) for w in words]) if words else 0

        # Special characters
        features['exclamation_count'] = text.count('!')
        features['question_count'] = text.count('?')
        features['dollar_count'] = text.count('$')
        features['ellipsis_count'] = text.count('...')

        total_chars = max(len(text), 1)
        special = sum(1 for c in text if not c.isalnum() and not c.isspace())
        features['special_char_ratio'] = round(special / total_chars, 4)

        upper_chars = sum(1 for c in text if c.isupper())
        alpha_chars = max(sum(1 for c in text if c.isalpha()), 1)
        features['uppercase_ratio'] = round(upper_chars / alpha_chars, 4)

        # URLs
        urls = re.findall(r'https?://[^\s<>"\')\]]+', text)
        features['url_count'] = len(urls)
        features['ip_url_count'] = len([u for u in urls
            if re.search(r'https?://\d+\.\d+\.\d+\.\d+', u)])
        features['shortener_url_count'] = len([u for u in urls
            if any(s in u.lower() for s in URL_SHORTENERS)])
        features['long_url_count'] = len([u for u in urls if len(u) > 75])
        features['suspicious_tld_url_count'] = len([u for u in urls
            if any(u.lower().endswith(tld) or tld + '/' in u.lower()
                   for tld in SUSPICIOUS_TLDS)])
        features['total_suspicious_urls'] = (
            features['ip_url_count'] + features['shortener_url_count'] +
            features['long_url_count'] + features['suspicious_tld_url_count']
        )

        # Keywords
        features['urgency_count'] = sum(1 for w in URGENCY_WORDS if w in text_lower)
        features['credential_count'] = sum(1 for w in CREDENTIAL_WORDS if w in text_lower)
        features['threat_count'] = sum(1 for w in THREAT_WORDS if w in text_lower)
        features['lure_count'] = sum(1 for w in LURE_WORDS if w in text_lower)
        features['brand_count'] = sum(1 for w in BRAND_WORDS if w in text_lower)
        features['total_phishing_keywords'] = (
            features['urgency_count'] + features['credential_count'] +
            features['threat_count'] + features['lure_count']
        )

        # Structural
        features['has_html'] = 1 if ('<html' in text_lower or '<a href' in text_lower
                                      or '<img' in text_lower or '<div' in text_lower) else 0
        features['has_subject'] = 1 if 'subject:' in text_lower else 0
        features['has_from'] = 1 if 'from:' in text_lower else 0
        features['has_reply_to'] = 1 if 'reply-to:' in text_lower else 0

        # Reply-to mismatch
        from_match = re.search(r'from:.*?([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+)', text_lower)
        reply_match = re.search(r'reply-to:.*?([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+)', text_lower)
        if from_match and reply_match:
            features['reply_to_mismatch'] = 0 if from_match.group(1) == reply_match.group(1) else 1
        else:
            features['reply_to_mismatch'] = 0

        # Counts
        emails_found = re.findall(r'[\w.+-]+@[\w-]+\.[\w.-]+', text)
        features['email_address_count'] = len(set(emails_found))

        ips = re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', text)
        features['ip_address_count'] = len(set(ips))

        action_phrases = ['click here', 'click below', 'click the link',
                          'open the attachment', 'download', 'sign in',
                          'log in', 'update now']
        features['action_phrase_count'] = sum(1 for p in action_phrases if p in text_lower)

        generic_greetings = ['dear customer', 'dear user', 'dear member',
                             'dear account holder', 'dear sir', 'dear madam',
                             'valued customer', 'dear valued']
        features['generic_greeting'] = 1 if any(g in text_lower for g in generic_greetings) else 0

        return features

    # ── URL Heuristic Scoring ────────────────────────────

    def _compute_url_heuristic(self, text):
        """
        URL-based phishing score (0.0 = safe, 1.0 = phishing).
        Same logic as train_model.compute_url_heuristic_score()
        """
        urls = re.findall(r'https?://[^\s<>"\')\]]+', text)

        if not urls:
            return 0.1

        total_score = 0
        max_single = 0

        for url in urls:
            url_lower = url.lower()
            score = 0

            if re.search(r'https?://\d+\.\d+\.\d+\.\d+', url):
                score += 0.35

            if any(s in url_lower for s in URL_SHORTENERS):
                score += 0.25

            if any(url_lower.endswith(tld) or tld + '/' in url_lower
                   for tld in SUSPICIOUS_TLDS):
                score += 0.20

            if len(url) > 100:
                score += 0.15
            elif len(url) > 75:
                score += 0.08

            try:
                from urllib.parse import urlparse
                parsed = urlparse(url)
                hostname = parsed.hostname or ''
                if hostname.count('.') >= 3:
                    score += 0.20
                elif hostname.count('.') >= 2:
                    score += 0.08
            except Exception:
                pass

            if '@' in url:
                score += 0.30

            hex_count = url.count('%')
            if hex_count > 3:
                score += 0.15
            elif hex_count > 0:
                score += 0.05

            for brand in BRAND_WORDS:
                if brand in url_lower:
                    try:
                        from urllib.parse import urlparse
                        domain = urlparse(url).hostname or ''
                        if brand not in domain:
                            score += 0.25
                    except Exception:
                        score += 0.15

            score = min(score, 1.0)
            total_score += score
            max_single = max(max_single, score)

        avg_score = total_score / len(urls)
        combined = 0.6 * max_single + 0.4 * avg_score

        if len(urls) > 5:
            combined += 0.1
        elif len(urls) > 3:
            combined += 0.05

        return min(round(combined, 4), 1.0)
    


"""
import json
import os

import joblib
import numpy as np
import matplotlib.pyplot as plt
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics import (accuracy_score, classification_report,
                              confusion_matrix, roc_auc_score, roc_curve)
from sklearn.model_selection import train_test_split
from sklearn.naive_bayes import MultinomialNB

import config
from .module2_feature_extraction import FeatureExtractor


class PhishingClassifier:
    # Train, load, and run the dual-model ensemble.
    def __init__(self, models_folder, audit_manager):
        self.models_folder = models_folder
        self.audit_manager = audit_manager
        self.tfidf:  TfidfVectorizer       = None
        self.nb:     MultinomialNB          = None
        self.rf:     RandomForestClassifier = None
        self.feat_names: list               = []
        self.is_loaded = False

    # ── load saved models ────────────────────────────────────
    def load_models(self) -> bool:
        try:
            self.tfidf = joblib.load(config.TFIDF_PATH)
            self.nb    = joblib.load(config.NB_MODEL)
            self.rf    = joblib.load(config.RF_MODEL)
            self.feat_names = joblib.load(config.FEAT_NAMES)
            self.is_loaded = True
            return True
        except FileNotFoundError:
            self.is_loaded = False
            return False

    # ── train from scratch ───────────────────────────────────
    def train(self, texts: list, labels: list,
              structural_features: list) -> dict:
        """"""
        texts:                list of raw email body strings
        labels:               list of 0/1  (0=legit, 1=phish)
        structural_features:  list of 20-element lists
        Returns evaluation metrics dict.
        """"""
        # reproducibility
        RS = 42

        # ── pre-process text ─────────────────────────────────
        # fe = FeatureExtractor() then fe.preprocess(t). for t in texts
        clean = [FeatureExtractor.preprocess(t) for t in texts]

        # ── TF-IDF ───────────────────────────────────────────
        self.tfidf = TfidfVectorizer(
            max_features=10000, ngram_range=(1, 2),
            min_df=2, max_df=0.95, sublinear_tf=True)
        X_tfidf = self.tfidf.fit_transform(clean)

        # ── Structural ───────────────────────────────────────
        X_struct = np.array(structural_features, dtype=float)
        # replace nan/inf
        X_struct = np.nan_to_num(X_struct, nan=0.0,
                                  posinf=0.0, neginf=0.0)

        y = np.array(labels)

        # ── split ────────────────────────────────────────────
        idx = np.arange(len(y))
        (idx_tr, idx_te) = train_test_split(
            idx, test_size=0.2, random_state=RS, stratify=y)

        # ── Naive Bayes ──────────────────────────────────────
        self.nb = MultinomialNB(alpha=0.1)
        self.nb.fit(X_tfidf[idx_tr], y[idx_tr])
        nb_pred = self.nb.predict(X_tfidf[idx_te])
        nb_prob = self.nb.predict_proba(X_tfidf[idx_te])

        # ── Random Forest ────────────────────────────────────
        self.rf = RandomForestClassifier(
            n_estimators=200, max_depth=20,
            random_state=RS, n_jobs=-1)
        self.rf.fit(X_struct[idx_tr], y[idx_tr])
        rf_pred = self.rf.predict(X_struct[idx_te])
        rf_prob = self.rf.predict_proba(X_struct[idx_te])

        # ── ensemble ─────────────────────────────────────────
        ens_prob = (config.NB_WEIGHT * nb_prob[:, 1] +
                    config.RF_WEIGHT * rf_prob[:, 1])
        ens_pred = (ens_prob >= 0.5).astype(int)

        # ── save models ──────────────────────────────────────
        self.feat_names = FeatureExtractor.STRUCTURAL_FEATURE_NAMES
        joblib.dump(self.tfidf, config.TFIDF_PATH)
        joblib.dump(self.nb, config.NB_MODEL)
        joblib.dump(self.rf, config.RF_MODEL)
        joblib.dump(self.feat_names, config.FEAT_NAMES)
        self.is_loaded = True

        # ── metrics ──────────────────────────────────────────
        metrics = {
            "nb_accuracy":  float(accuracy_score(y[idx_te], nb_pred)),
            "rf_accuracy":  float(accuracy_score(y[idx_te], rf_pred)),
            "ens_accuracy": float(accuracy_score(y[idx_te], ens_pred)),
            "nb_auc": float(roc_auc_score(y[idx_te], nb_prob[:, 1])),
            "rf_auc": float(roc_auc_score(y[idx_te], rf_prob[:, 1])),
            "ens_auc": float(roc_auc_score(y[idx_te], ens_prob)),
            "nb_report": classification_report(
                y[idx_te], nb_pred, target_names=["Legit", "Phish"],
                output_dict=True),
            "rf_report": classification_report(
                y[idx_te], rf_pred, target_names=["Legit", "Phish"],
                output_dict=True),
            "ens_report": classification_report(
                y[idx_te], ens_pred, target_names=["Legit", "Phish"],
                output_dict=True),
            "confusion_matrix": confusion_matrix(
                y[idx_te], ens_pred).tolist(),
            "test_size": len(idx_te),
            "train_size": len(idx_tr),
        }
        
        # ── generate ROC curves ──────────────────────────────
        self._plot_roc_curves(y[idx_te], nb_prob[:, 1], 
                              rf_prob[:, 1], ens_prob)
        
        return metrics

    # ── prediction ───────────────────────────────────────────
    def predict(self, text: str, structural_feats: list) -> dict:
        """"""
        Run both models + ensemble on a single email.
        Returns dict with classification, confidence, details.
        """"""
        if not self.is_loaded:
            raise RuntimeError("Models not loaded. Run train_model.py first.")

        clean = FeatureExtractor.preprocess(text)
        X_tfidf = self.tfidf.transform([clean])

        X_struct = np.array([structural_feats], dtype=float)
        X_struct = np.nan_to_num(X_struct, nan=0.0,
                                  posinf=0.0, neginf=0.0)

        nb_prob = self.nb.predict_proba(X_tfidf)[0]   # [p_legit, p_phish]
        rf_prob = self.rf.predict_proba(X_struct)[0]

        ens_phish = (config.NB_WEIGHT * nb_prob[1] +
                     config.RF_WEIGHT * rf_prob[1])

        classification = "Phishing" if ens_phish >= 0.5 else "Legitimate"
        confidence = max(ens_phish, 1 - ens_phish)

        top_words = self._top_words(clean, top_n=10)

        return {
            "classification": classification,
            "confidence": round(float(confidence), 4),
            "nb_phishing_prob": round(float(nb_prob[1]), 4),
            "rf_phishing_prob": round(float(rf_prob[1]), 4),
            "ensemble_prob": round(float(ens_phish), 4),
            "top_words": top_words,
            "rf_feature_importances": self._rf_importances(),
        }

    # ── explainability helpers ───────────────────────────────
    def _plot_roc_curves(self, y_test, nb_probs, rf_probs, ens_probs):
        # Generate and save ROC curves for all three models.
        plt.figure(figsize=(10, 8))
        
        # NB curve
        nb_fpr, nb_tpr, _ = roc_curve(y_test, nb_probs)
        nb_auc = roc_auc_score(y_test, nb_probs)
        plt.plot(nb_fpr, nb_tpr, label=f'Naive Bayes (AUC={nb_auc:.3f})', linewidth=2)
        
        # RF curve
        rf_fpr, rf_tpr, _ = roc_curve(y_test, rf_probs)
        rf_auc = roc_auc_score(y_test, rf_probs)
        plt.plot(rf_fpr, rf_tpr, label=f'Random Forest (AUC={rf_auc:.3f})', linewidth=2)
        
        # Ensemble curve
        ens_fpr, ens_tpr, _ = roc_curve(y_test, ens_probs)
        ens_auc = roc_auc_score(y_test, ens_probs)
        plt.plot(ens_fpr, ens_tpr, label=f'Ensemble (AUC={ens_auc:.3f})', 
                 linewidth=2.5, linestyle='--')
        
        # Baseline
        plt.plot([0, 1], [0, 1], 'k--', label='Random Classifier', linewidth=1.5)
        
        plt.xlabel('False Positive Rate', fontsize=12)
        plt.ylabel('True Positive Rate', fontsize=12)
        plt.title('ROC Curves - Phishing Classifier Ensemble', fontsize=14, fontweight='bold')
        plt.legend(loc='lower right', fontsize=11)
        plt.grid(True, alpha=0.3)
        plt.tight_layout()
        
        # Save to models folder
        save_path = os.path.join(config.MODELS_DIR, 'roc_curves.png')# Ensure the directory exists. changed to config.MODELS_DIR from MODELS_FOLDER to save in the correct location.
        os.makedirs(config.MODELS_DIR, exist_ok=True)
        plt.savefig(save_path, dpi=300, bbox_inches='tight')
        plt.close()
        print(f"[✓] ROC curves saved to {save_path}")

    # ── explainability helpers ───────────────────────────────
    def _top_words(self, clean_text: str, top_n: int = 10):
        """"""
        Which TF-IDF terms most increased the phishing probability?
        Uses log-probability difference per token.
        """"""
        vec = self.tfidf.transform([clean_text])
        feature_names = self.tfidf.get_feature_names_out()
        log_probs = self.nb.feature_log_prob_    # shape (2, n_features)

        # contribution  = tfidf_weight * (log_prob_phish - log_prob_legit)
        diff = log_probs[1] - log_probs[0]       # per feature
        nonzero = vec.nonzero()[1]
        contributions = []
        for idx in nonzero:
            contributions.append(
                (feature_names[idx],
                 round(float(vec[0, idx] * diff[idx]), 4)))

        contributions.sort(key=lambda x: abs(x[1]), reverse=True)
        return contributions[:top_n]

    def _rf_importances(self, top_n: int = 10):
        imps = self.rf.feature_importances_
        pairs = list(zip(self.feat_names, [round(float(v), 4)
                                            for v in imps]))
        pairs.sort(key=lambda x: x[1], reverse=True)
        return pairs[:top_n]
"""