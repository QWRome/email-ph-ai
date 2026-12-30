"""
MODULE 4 - Forensic Indicator Analyzer.
──────────────────────────────────────────
• URL analysis + known-bad-list check
• Domain reputation heuristic scoring
• Sender spoofing detection
• Obfuscation detection (homoglyphs, URL shorteners)
• Campaign linking (simple clustering by sender domain)
"""


import re


class IndicatorAnalyzer:

    def analyze(self, email_text, features=None):
        """Analyze email for indicators of compromise."""
        if features is None:
            features = {}

        result = {
            'iocs': [],
            'phishing_indicators': [],
            'risk_scores': {},
            'risk_level': 'low',
            'manipulation_score': 0
        }

        text_lower = email_text.lower()

        # --- IOC Extraction ---

        # Suspicious URLs
        urls = features.get('urls', [])
        for url_obj in urls:
            if isinstance(url_obj, dict) and url_obj.get('suspicious'):
                result['iocs'].append({
                    'type': 'URL',
                    'value': url_obj['url'],
                    'severity': 'high',
                    'description': url_obj.get('note', 'Suspicious URL detected')
                })

        # IP addresses in body
        ips = re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', email_text)
        for ip in set(ips):
            if not ip.startswith(('10.', '192.168.', '127.')):
                result['iocs'].append({
                    'type': 'IP',
                    'value': ip,
                    'severity': 'medium',
                    'description': 'Public IP address found in email'
                })

        # Email addresses in body
        emails = re.findall(r'[\w.+-]+@[\w-]+\.[\w.-]+', email_text)
        sender = features.get('sender', '')
        for em in set(emails):
            if em != sender and 'reply' not in em.lower():
                result['iocs'].append({
                    'type': 'Email',
                    'value': em,
                    'severity': 'low',
                    'description': 'Email address found in body'
                })

        # Suspicious domains
        domains = re.findall(r'(?:https?://)?(?:www\.)?([a-zA-Z0-9-]+(?:\.[a-zA-Z]{2,})+)', email_text)
        suspicious_tlds = ['.xyz', '.tk', '.ml', '.ga', '.cf', '.top', '.buzz', '.club']
        for domain in set(domains):
            for tld in suspicious_tlds:
                if domain.endswith(tld):
                    result['iocs'].append({
                        'type': 'Domain',
                        'value': domain,
                        'severity': 'high',
                        'description': f'Suspicious TLD: {tld}'
                    })

        # --- Phishing Indicators ---

        # Urgency
        urgency_phrases = ['act now', 'immediately', 'urgent', 'expire',
                           'suspend', 'within 24 hours', 'action required']
        found_urgency = [p for p in urgency_phrases if p in text_lower]
        if found_urgency:
            result['phishing_indicators'].append(
                f'Urgency language detected: {", ".join(found_urgency)}'
            )

        # Credential requests
        cred_phrases = ['password', 'login', 'credential', 'username',
                        'social security', 'ssn', 'credit card', 'bank account']
        found_creds = [p for p in cred_phrases if p in text_lower]
        if found_creds:
            result['phishing_indicators'].append(
                f'Credential/sensitive data request: {", ".join(found_creds)}'
            )

        # Threat/fear language
        threat_phrases = ['unauthorized', 'compromised', 'locked', 'disabled',
                          'fraud', 'illegal', 'violation', 'terminated']
        found_threats = [p for p in threat_phrases if p in text_lower]
        if found_threats:
            result['phishing_indicators'].append(
                f'Threat/fear language: {", ".join(found_threats)}'
            )

        # Too-good-to-be-true
        lure_phrases = ['winner', 'congratulations', 'prize', 'lottery',
                        'inheritance', 'million dollars', 'free gift', 'selected']
        found_lures = [p for p in lure_phrases if p in text_lower]
        if found_lures:
            result['phishing_indicators'].append(
                f'Lure/bait language: {", ".join(found_lures)}'
            )

        # Impersonation
        brand_words = ['paypal', 'microsoft', 'apple', 'google', 'amazon',
                       'netflix', 'facebook', 'instagram', 'wells fargo',
                       'chase', 'bank of america', 'irs', 'federal']
        found_brands = [b for b in brand_words if b in text_lower]
        if found_brands:
            result['phishing_indicators'].append(
                f'Brand name mentioned: {", ".join(found_brands)}'
            )

        # Mismatched sender
        sender = features.get('sender', '')
        if sender and sender != 'N/A':
            sender_domain = sender.split('@')[-1].strip('>').lower() if '@' in sender else ''
            if sender_domain:
                for brand in found_brands:
                    if brand not in sender_domain:
                        result['phishing_indicators'].append(
                            f'Possible impersonation: mentions {brand} but sent from {sender_domain}'
                        )
                        break

        # HTML in email
        if features.get('has_html'):
            result['phishing_indicators'].append('Email contains HTML content')

        # Suspicious URL count
        suspicious_url_count = sum(
            1 for u in urls if isinstance(u, dict) and u.get('suspicious')
        )
        if suspicious_url_count > 0:
            result['phishing_indicators'].append(
                f'{suspicious_url_count} suspicious URL(s) detected'
            )

        # --- Risk Scores ---
        header_score = 0
        content_score = 0
        url_score = 0
        social_score = 0

        # Header risk
        if features.get('spf') == 'fail':
            header_score += 30
        if features.get('dkim') == 'fail':
            header_score += 30
        if features.get('dmarc') == 'fail':
            header_score += 20
        if sender and sender != 'N/A' and found_brands:
            header_score += 20
        header_score = min(header_score, 100)

        # Content risk
        content_score = min(len(found_creds) * 15 + len(found_threats) * 15 +
                           len(found_lures) * 20, 100)

        # URL risk
        total_urls = len(urls)
        if total_urls > 0:
            url_score = min(int((suspicious_url_count / max(total_urls, 1)) * 100) + suspicious_url_count * 10, 100)

        # Social engineering risk
        social_score = min(len(found_urgency) * 15 + len(found_threats) * 15 +
                           len(found_lures) * 20 + len(found_brands) * 10, 100)

        result['risk_scores'] = {
            'Header Analysis': header_score,
            'Content Analysis': content_score,
            'URL Analysis': url_score,
            'Social Engineering': social_score
        }

        # Manipulation score (0-10)
        result['manipulation_score'] = min(10, (
            len(found_urgency) + len(found_threats) +
            len(found_lures) + len(found_creds)
        ))

        # Overall risk level
        avg_risk = sum(result['risk_scores'].values()) / max(len(result['risk_scores']), 1)
        if avg_risk >= 60:
            result['risk_level'] = 'critical'
        elif avg_risk >= 40:
            result['risk_level'] = 'high'
        elif avg_risk >= 20:
            result['risk_level'] = 'medium'
        else:
            result['risk_level'] = 'low'

        return result


"""
import re
import json
from collections import Counter

import tldextract
import config

from .module2_feature_extraction import (
    FeatureExtractor, URL_RE, EMAIL_RE, DOMAIN_RE)


# ── small hardcoded blacklist (extend as needed) ──────────────
BLACKLIST_DOMAINS = {
    "malicious-example.com", "phish-test.tk", "evil-login.ml",
    "secure-update.xyz", "account-verify.ga",
}

# ── homoglyph map (subset) ───────────────────────────────────
HOMOGLYPHS = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c",
    "і": "i", "ј": "j", "ĺ": "l", "ɡ": "g", "ṃ": "m",
    "0": "o", "1": "l",
}


class ForensicIndicators:
    def __init__(self, audit_manager):
        self.audit_manager = audit_manager
    # ── URL analysis ─────────────────────────────────────────
    @staticmethod
    def analyze_urls(text: str) -> list:
        urls = FeatureExtractor.extract_urls(text)
        results = []
        for url in urls:
            info = ForensicIndicators._score_url(url)
            results.append(info)
        return results

    @staticmethod
    def _score_url(url: str) -> dict:
        extracted = tldextract.extract(url)
        full_domain = f"{extracted.domain}.{extracted.suffix}"
        risk = 0
        flags = []

        # blacklist
        if full_domain.lower() in BLACKLIST_DOMAINS:
            risk += 40
            flags.append("BLACKLISTED_DOMAIN")

        # suspicious TLD
        if f".{extracted.suffix}" in config.SUSPICIOUS_TLDS:
            risk += 20
            flags.append("SUSPICIOUS_TLD")

        # IP-based URL
        if re.match(r'https?://\d{1,3}(\.\d{1,3}){3}', url):
            risk += 25
            flags.append("IP_BASED_URL")

        # URL shortener
        if any(s in url.lower() for s in config.URL_SHORTENERS):
            risk += 15
            flags.append("URL_SHORTENER")

        # excessive sub-domains
        sub = extracted.subdomain
        if sub and sub.count(".") >= 2:
            risk += 15
            flags.append("EXCESSIVE_SUBDOMAINS")

        # long URL
        if len(url) > 100:
            risk += 10
            flags.append("LONG_URL")

        # @ sign in URL (credential trick)
        if "@" in url:
            risk += 30
            flags.append("AT_SIGN_IN_URL")

        # https check
        if url.lower().startswith("http://"):
            risk += 10
            flags.append("NO_HTTPS")

        # homoglyphs in domain
        homo = ForensicIndicators._check_homoglyphs(full_domain)
        if homo:
            risk += 30
            flags.append("HOMOGLYPH_DETECTED")

        return {
            "url": url,
            "domain": full_domain,
            "subdomain": extracted.subdomain,
            "tld": extracted.suffix,
            "risk_score": min(risk, 100),
            "flags": flags,
            "homoglyph_details": homo,
        }

    # ── domain reputation (heuristic) ───────────────────────
    @staticmethod
    def domain_reputation(domain: str) -> dict:
        score = 50       # neutral default
        notes = []
        ext = tldextract.extract(domain)

        if f".{ext.suffix}" in config.SUSPICIOUS_TLDS:
            score -= 25
            notes.append("Suspicious TLD")
        if len(ext.domain) > 20:
            score -= 10
            notes.append("Long domain name")
        if re.search(r'\d{4,}', ext.domain):
            score -= 15
            notes.append("Many digits in domain")
        if ext.domain.lower() in BLACKLIST_DOMAINS:
            score = 0
            notes.append("Blacklisted")
        if ext.suffix in ("com", "org", "net", "edu", "gov"):
            score += 10
            notes.append("Common TLD")

        return {
            "domain": domain,
            "reputation_score": max(0, min(100, score)),
            "notes": notes,
        }

    # ── spoofing detection ───────────────────────────────────
    @staticmethod
    def detect_spoofing(email_data: dict) -> dict:
        indicators = {"spoofing_suspected": False, "reasons": []}

        headers = {}
        h_json = email_data.get("headers_json", "{}")
        if isinstance(h_json, str):
            try:
                headers = json.loads(h_json)
            except json.JSONDecodeError:
                pass

        frm     = headers.get("From", email_data.get("sender", ""))
        reply   = headers.get("Reply-To", "")
        ret     = headers.get("Return-Path", "")

        frm_m   = EMAIL_RE.search(frm)
        reply_m = EMAIL_RE.search(reply)
        ret_m   = EMAIL_RE.search(ret)

        frm_domain   = frm_m.group().split("@")[1] if frm_m else ""
        reply_domain = reply_m.group().split("@")[1] if reply_m else ""
        ret_domain   = ret_m.group().split("@")[1] if ret_m else ""

        if reply_domain and frm_domain and reply_domain != frm_domain:
            indicators["spoofing_suspected"] = True
            indicators["reasons"].append(
                f"Reply-To domain ({reply_domain}) ≠ "
                f"From domain ({frm_domain})")

        if ret_domain and frm_domain and ret_domain != frm_domain:
            indicators["spoofing_suspected"] = True
            indicators["reasons"].append(
                f"Return-Path domain ({ret_domain}) ≠ "
                f"From domain ({frm_domain})")

        # display name trick:  "PayPal <evil@hack.tk>"
        if frm:
            display = frm.split("<")[0].strip().lower()
            legit_brands = ["paypal", "apple", "microsoft", "google",
                            "amazon", "netflix", "bank"]
            for brand in legit_brands:
                if brand in display and frm_domain and brand not in frm_domain:
                    indicators["spoofing_suspected"] = True
                    indicators["reasons"].append(
                        f"Display name contains '{brand}' but "
                        f"domain is '{frm_domain}'")
                    break

        return indicators

    # ── obfuscation detection ────────────────────────────────
    @staticmethod
    def detect_obfuscation(text: str) -> dict:
        findings = {"obfuscation_detected": False, "techniques": []}

        # HTML entities for letters
        if re.search(r'&#\d+;', text) or re.search(r'&[a-z]+;', text):
            findings["obfuscation_detected"] = True
            findings["techniques"].append("HTML_ENTITY_ENCODING")

        # base64 blobs in body
        if re.search(r'[A-Za-z0-9+/]{40,}={0,2}', text):
            findings["techniques"].append("POSSIBLE_BASE64_BLOB")

        # zero-width characters
        for zwc in ["\u200b", "\u200c", "\u200d", "\ufeff"]:
            if zwc in text:
                findings["obfuscation_detected"] = True
                findings["techniques"].append("ZERO_WIDTH_CHARACTERS")
                break

        # URL shorteners
        urls = FeatureExtractor.extract_urls(text)
        if any(s in u.lower() for u in urls
               for s in config.URL_SHORTENERS):
            findings["obfuscation_detected"] = True
            findings["techniques"].append("URL_SHORTENER")

        return findings

    # ── homoglyph check ──────────────────────────────────────
    @staticmethod
    def _check_homoglyphs(domain: str) -> list:
        found = []
        for char in domain:
            if char in HOMOGLYPHS:
                found.append({
                    "character": char,
                    "looks_like": HOMOGLYPHS[char],
                    "position": domain.index(char),
                })
        return found

    # ── campaign clustering (simple) ─────────────────────────
    @staticmethod
    def cluster_campaigns(email_list: list) -> dict:
        campaigns = {}
        for em in email_list:
            sender = em.get("sender", "")
            m = EMAIL_RE.search(sender)
            domain = m.group().split("@")[1] if m else "unknown"
            campaigns.setdefault(domain, []).append(em.get("email_id"))
        # only domains with >1 email
        return {d: ids for d, ids in campaigns.items() if len(ids) > 1}

    # ── full IoC report for one email ────────────────────────
    @staticmethod
    def generate_indicators(email_data: dict) -> dict:
        text = email_data.get("body_text", "")
        return {
            "url_analysis":  ForensicIndicators.analyze_urls(text),
            "spoofing":      ForensicIndicators.detect_spoofing(email_data),
            "obfuscation":   ForensicIndicators.detect_obfuscation(text),
            "urgency":       {
                "count": FeatureExtractor.count_urgency(text)[0],
                "keywords": FeatureExtractor.count_urgency(text)[1],
            },
        }
"""