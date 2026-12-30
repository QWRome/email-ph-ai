"""
MODULE 2 - Email Feature Extraction Engine
────────────────────────────────────────────
• Header analysis  (SPF / DKIM / DMARC flags, hop count from Received, sender domain vs. Return-Path, etc.)
• Body analysis    (TF-IDF prep, URL extraction, urgency keywords)
• Structural features vector  (for Random Forest input)
"""
"""
import warnings
from bs4 import MarkupResemblesLocatorWarning

# This tells Python: "I know some emails look like URLs, just parse them anyway."
warnings.filterwarnings("ignore", category=MarkupResemblesLocatorWarning)
"""

import re
from email import message_from_string

try:
    from nltk.sentiment.vader import SentimentIntensityAnalyzer
    _vader = SentimentIntensityAnalyzer()
except Exception:
    _vader = None

URGENCY_WORDS = [
    'urgent', 'immediately', 'asap', 'right away', 'act now',
    'expire', 'deadline', 'suspend', 'terminate', 'locked',
    'limited time', 'within 24 hours', 'action required'
]

SUSPICIOUS_KEYWORDS = [
    'verify your account', 'click here', 'confirm your identity',
    'update your information', 'unusual activity', 'password',
    'ssn', 'social security', 'bank account', 'credit card',
    'wire transfer', 'western union', 'bitcoin', 'cryptocurrency',
    'congratulations', 'you have won', 'lottery', 'inheritance',
    'nigerian', 'prince', 'beneficiary', 'claim your',
    'login credentials', 'reset your password', 'unauthorized access'
]


class FeatureExtractor:

    def extract(self, email_text):
        """Extract all features from email text. Returns a dict."""
        result = {
            'subject': 'N/A',
            'sender': 'N/A',
            'recipient': 'N/A',
            'date': 'N/A',
            'message_id': '',
            'urls': [],
            'ip_addresses': [],
            'suspicious_keywords': [],
            'urgency': 'Low',
            'sentiment': 'Neutral',
            'sentiment_score': 0.0,
            'spf': 'N/A',
            'dkim': 'N/A',
            'dmarc': 'N/A',
            'body_text': '',
            'has_html': False,
            'word_count': 0
        }

        try:
            # Try parsing as structured email
            msg = message_from_string(email_text)

            result['subject'] = str(msg.get('Subject', 'N/A'))
            result['sender'] = str(msg.get('From', 'N/A'))
            result['recipient'] = str(msg.get('To', 'N/A'))
            result['date'] = str(msg.get('Date', 'N/A'))
            result['message_id'] = str(msg.get('Message-ID', ''))

            # Auth headers
            auth = str(msg.get('Authentication-Results', ''))
            if 'spf=pass' in auth.lower():
                result['spf'] = 'pass'
            elif 'spf=fail' in auth.lower():
                result['spf'] = 'fail'

            if 'dkim=pass' in auth.lower():
                result['dkim'] = 'pass'
            elif 'dkim=fail' in auth.lower():
                result['dkim'] = 'fail'

            if 'dmarc=pass' in auth.lower():
                result['dmarc'] = 'pass'
            elif 'dmarc=fail' in auth.lower():
                result['dmarc'] = 'fail'

            # Get body
            if msg.is_multipart():
                for part in msg.walk():
                    ct = part.get_content_type()
                    if ct == 'text/html':
                        result['has_html'] = True
                    if ct == 'text/plain':
                        payload = part.get_payload(decode=True)
                        if payload:
                            result['body_text'] = payload.decode('utf-8', errors='ignore')
            else:
                payload = msg.get_payload(decode=True)
                if payload:
                    result['body_text'] = payload.decode('utf-8', errors='ignore')
                else:
                    result['body_text'] = msg.get_payload()

        except Exception:
            # Fallback: manual header parsing
            result['body_text'] = email_text
            for line in email_text.split('\n'):
                ls = line.strip()
                ll = ls.lower()
                if ll.startswith('subject:') and result['subject'] == 'N/A':
                    result['subject'] = ls.split(':', 1)[1].strip()
                elif ll.startswith('from:') and result['sender'] == 'N/A':
                    result['sender'] = ls.split(':', 1)[1].strip()
                elif ll.startswith('to:') and result['recipient'] == 'N/A':
                    result['recipient'] = ls.split(':', 1)[1].strip()
                elif ll.startswith('date:') and result['date'] == 'N/A':
                    result['date'] = ls.split(':', 1)[1].strip()

        if not result['body_text']:
            result['body_text'] = email_text

        body = result['body_text']
        full_text = email_text.lower()

        # Word count
        result['word_count'] = len(body.split())

        # URLs
        urls_found = re.findall(r'https?://[^\s<>"\')\]]+', email_text)
        for u in urls_found[:30]:
            suspicious = False
            note = ''
            if re.search(r'https?://\d+\.\d+\.\d+\.\d+', u):
                suspicious = True
                note = 'IP-based URL'
            elif any(s in u.lower() for s in ['bit.ly', 'tinyurl', 'goo.gl', 't.co']):
                suspicious = True
                note = 'URL shortener'
            elif len(u) > 100:
                suspicious = True
                note = 'Excessively long URL'
            result['urls'].append({'url': u, 'suspicious': suspicious, 'note': note})

        # IP addresses
        ips = re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', email_text)
        result['ip_addresses'] = list(set(ips))

        # Suspicious keywords
        for kw in SUSPICIOUS_KEYWORDS:
            if kw in full_text:
                result['suspicious_keywords'].append(kw)

        # Urgency
        urgency_count = sum(1 for w in URGENCY_WORDS if w in full_text)
        if urgency_count >= 3:
            result['urgency'] = 'High'
        elif urgency_count >= 1:
            result['urgency'] = 'Medium'
        else:
            result['urgency'] = 'Low'

        # Sentiment
        if _vader:
            try:
                scores = _vader.polarity_scores(body)
                compound = scores['compound']
                result['sentiment_score'] = round(compound, 3)
                if compound >= 0.05:
                    result['sentiment'] = 'Positive'
                elif compound <= -0.05:
                    result['sentiment'] = 'Negative'
                else:
                    result['sentiment'] = 'Neutral'
            except Exception:
                pass

        # HTML check
        if '<html' in full_text or '<a href' in full_text:
            result['has_html'] = True

        return result











"""
import json
import re
from collections import Counter

from bs4 import BeautifulSoup
from nltk.corpus import stopwords
from nltk.tokenize import word_tokenize, sent_tokenize
from nltk.stem import WordNetLemmatizer

import config


STOP_WORDS  = set(stopwords.words("english"))
LEMMATIZER  = WordNetLemmatizer()

# ── compiled patterns ─────────────────────────────────────────
URL_RE    = re.compile(
    r'https?://[^\s<>"\')\]]+|www\.[^\s<>"\')\]]+', re.I)
EMAIL_RE  = re.compile(r'[\w.+-]+@[\w-]+\.[\w.-]+')
IP_URL_RE = re.compile(r'https?://\d{1,3}(\.\d{1,3}){3}')
DOMAIN_RE = re.compile(r'https?://([^/]+)')


class FeatureExtractor:
    # Extract ML-ready features from an email record dict.
    def __init__(self, audit_manager):
        self.audit_manager = audit_manager

    STRUCTURAL_FEATURE_NAMES = [
        "text_length", "word_count", "avg_word_length",
        "capital_ratio", "special_char_count", "exclamation_count",
        "question_mark_count", "url_count", "email_addr_count",
        "has_html_tags", "urgency_word_count", "has_ip_url",
        "suspicious_tld_count", "url_shortener_count",
        "digit_ratio", "money_symbol_count", "sentence_count",
        "has_javascript", "has_form_tag", "link_text_mismatch",
    ]

    # ── text pre-processing ──────────────────────────────────
    @staticmethod
    def preprocess(text: str) -> str:
        # Lower-case, strip HTML, remove noise, lemmatize.
        # strip HTML
        # Instead of the previous approach of just using BeautifulSoup to get text, we can wrap the input in a <html> tag to help BeautifulSoup parse it more effectively. This can improve the accuracy of text extraction, especially for malformed HTML. We also use a separator to preserve some spacing between tags, which can help with tokenization and feature extraction later on.
        # text = BeautifulSoup(f"<html>{text}</html>", "html.parser").get_text(separator=" ")
        text = BeautifulSoup(text, "html.parser").get_text(separator=" ")
        text = text.lower()
        text = re.sub(r"http\S+|www\.\S+", " urltoken ", text)
        text = re.sub(r"[\w.+-]+@[\w-]+\.[\w.-]+", " emailtoken ", text)
        text = re.sub(r"[^a-z\s]", " ", text)
        tokens = word_tokenize(text)
        tokens = [LEMMATIZER.lemmatize(t) for t in tokens
                  if t not in STOP_WORDS and len(t) > 2]
        return " ".join(tokens)

    # ── structural features (20-dim vector) ──────────────────
    @staticmethod
    def extract_structural(email_data: dict) -> list:
        """"""
        Return a list of 20 numeric features in the order
        defined by STRUCTURAL_FEATURE_NAMES.
        Works with raw body text (no headers required).
        """"""
        text = email_data.get("body_text", "")

        urls   = URL_RE.findall(text)
        emails_found = EMAIL_RE.findall(text)
        words  = text.split()
        chars  = list(text)

        alpha = [c for c in chars if c.isalpha()]
        n_alpha = len(alpha) or 1
        upper_count = sum(1 for c in alpha if c.isupper())

        urgency = sum(
            1 for kw in config.URGENCY_KEYWORDS
            if kw in text.lower())

        suspicious_tld = sum(
            1 for u in urls
            for tld in config.SUSPICIOUS_TLDS
            if tld in u.lower())

        shortener_count = sum(
            1 for u in urls
            for s in config.URL_SHORTENERS
            if s in u.lower())

        try:
            sents = sent_tokenize(text)
        except Exception:
            sents = text.split(".")

        features = [
            len(text),                                       # text_length
            len(words),                                      # word_count
            (sum(len(w) for w in words) / max(len(words), 1)),  # avg_word_length
            upper_count / n_alpha,                           # capital_ratio
            sum(1 for c in chars if not c.isalnum() and not c.isspace()),
            text.count("!"),                                 # exclamation
            text.count("?"),                                 # question_mark
            len(urls),                                       # url_count
            len(emails_found),                               # email_addr_count
            int(bool(re.search(r"<\s*[a-z]+[\s>]", text, re.I))),  # html
            urgency,                                         # urgency
            int(bool(IP_URL_RE.search(text))),               # ip_url
            suspicious_tld,                                  # susp_tld
            shortener_count,                                 # shortener
            sum(c.isdigit() for c in chars) / max(len(chars), 1),  # digit_ratio
            sum(1 for c in chars if c in "$€£¥"),            # money
            len(sents),                                      # sentences
            int("javascript" in text.lower()),               # js
            int(bool(re.search(r"<\s*form", text, re.I))),   # form_tag
            0,   # link_text_mismatch placeholder
        ]

        # link-text mismatch (anchor text ≠ href)
        try:
            
            soup = BeautifulSoup(text, "html.parser") # Revert to original approach without wrapping, as it may cause issues with certain email formats. We can handle malformed HTML with BeautifulSoup's built-in robustness without forcing a wrapper.
            mismatches = 0
            for a in soup.find_all("a", href=True):
                href = a["href"]
                txt  = a.get_text()
                if href.startswith("http") and txt.startswith("http"):
                    if DOMAIN_RE.search(href) and DOMAIN_RE.search(txt):
                        if (DOMAIN_RE.search(href).group(1) !=
                                DOMAIN_RE.search(txt).group(1)):
                            mismatches += 1
            features[-1] = mismatches
        except Exception:
            pass

        return features

    # ── header features (forensic, not ML) ───────────────────
    @staticmethod
    def extract_header_features(headers: dict) -> dict:
        # Parse header fields for forensic analysis.
        info = {
            "spf_pass": False,
            "dkim_pass": False,
            "dmarc_pass": False,
            "hop_count": 0,
            "sender_domain": "",
            "return_path_domain": "",
            "reply_to_mismatch": False,
            "originating_ip": "",
            "x_headers": {},
        }
        if not headers:
            return info

        # Authentication-Results
        auth = headers.get("Authentication-Results", "")
        info["spf_pass"]  = "spf=pass" in auth.lower()
        info["dkim_pass"] = "dkim=pass" in auth.lower()
        info["dmarc_pass"] = "dmarc=pass" in auth.lower()

        # Received-SPF fallback
        rspf = headers.get("Received-SPF", "")
        if not info["spf_pass"] and rspf:
            info["spf_pass"] = rspf.lower().startswith("pass")

        # hop count
        received_vals = [v for k, v in headers.items()
                         if k.lower() == "received"]
        if isinstance(received_vals, str):
            received_vals = [received_vals]
        info["hop_count"] = len(received_vals) if isinstance(received_vals, list) else 0

        # sender domain
        frm = headers.get("From", "")
        m = EMAIL_RE.search(frm)
        info["sender_domain"] = m.group().split("@")[1] if m else ""

        rp = headers.get("Return-Path", "")
        m2 = EMAIL_RE.search(rp)
        info["return_path_domain"] = m2.group().split("@")[1] if m2 else ""

        # reply-to mismatch
        reply_to = headers.get("Reply-To", "")
        if reply_to and frm:
            r_m = EMAIL_RE.search(reply_to)
            f_m = EMAIL_RE.search(frm)
            if r_m and f_m:
                info["reply_to_mismatch"] = (
                    r_m.group().split("@")[1] != f_m.group().split("@")[1])

        # originating IP
        for recv in (received_vals
                     if isinstance(received_vals, list)
                     else [received_vals]):
            ip_m = re.search(r'\[(\d{1,3}(?:\.\d{1,3}){3})\]',
                             str(recv))
            if ip_m:
                info["originating_ip"] = ip_m.group(1)
                break

        # X-headers
        info["x_headers"] = {k: v for k, v in headers.items()
                             if k.lower().startswith("x-")}
        return info

    # ── URL extraction ───────────────────────────────────────
    @staticmethod
    def extract_urls(text: str) -> list:
        return URL_RE.findall(text)

    # ── urgency keywords ─────────────────────────────────────
    @staticmethod
    def count_urgency(text: str) -> tuple:
        # Return (count, [matched keywords]).
        lower = text.lower()
        found = [kw for kw in config.URGENCY_KEYWORDS if kw in lower]
        return len(found), found
"""