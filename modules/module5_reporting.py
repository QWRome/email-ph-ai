"""
MODULE 5 - Reporting & Visualization.
──────────────────────────────────────
• Phishing vs legitimate distribution chart
• Most common phishing keywords (word cloud)
• Suspicious sender domains ranked
• Timeline of phishing campaign
• Court-admissible PDF forensic report
"""

"""
Email Forensics AI - Module 5: Report Generation

Generates:
  • JSON forensic report (original functionality).
  • Court-admissible PDF forensic report with:
      - Title page
      - Executive summary
      - Methodology
      - Evidence inventory
      - Detailed findings
      - Chain of custody
      - Analyst certification
"""

import os
import json
from datetime import datetime
import config

from reportlab.lib.pagesizes import A4
from reportlab.lib.units import mm, inch
from reportlab.lib.colors import (
    HexColor, black, white, grey, red, green, orange
)
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_JUSTIFY, TA_RIGHT
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    PageBreak, HRFlowable, KeepTogether
)
from reportlab.platypus.flowables import Flowable


# ── Brand Colours ────────────────────────────────────────
NAVY       = HexColor('#0a0e17')
DARK_BLUE  = HexColor('#111827')
BLUE       = HexColor('#3b82f6')
LIGHT_BLUE = HexColor('#dbeafe')
DARK_GREY  = HexColor('#1e293b')
MID_GREY   = HexColor('#64748b')
LIGHT_GREY = HexColor('#f1f5f9')
RED_ACCENT = HexColor('#ef4444')
GREEN_ACC  = HexColor('#22c55e')
ORANGE_ACC = HexColor('#f97316')
WHITE      = white
BLACK      = black


# ── Custom Flowable: coloured box ────────────────────────

class ColorBox(Flowable):
    """A rounded rectangle with text inside."""

    def __init__(self, text, bg_color, text_color=WHITE,
                 width=60, height=20, font_size=8):
        super().__init__()
        self.text = text
        self.bg = bg_color
        self.tc = text_color
        self.width = width
        self.height = height
        self.fs = font_size

    def draw(self):
        self.canv.setFillColor(self.bg)
        self.canv.roundRect(0, 0, self.width, self.height, 3, fill=1,
                            stroke=0)
        self.canv.setFillColor(self.tc)
        self.canv.setFont('Helvetica-Bold', self.fs)
        self.canv.drawCentredString(self.width / 2,
                                    (self.height - self.fs) / 2 + 1,
                                    self.text)


class ReportGenerator:

    def __init__(self):
        self.reports_dir = config.REPORTS_DIR
        os.makedirs(self.reports_dir, exist_ok=True)

    # ══════════════════════════════════════════════════════
    #  JSON report  (kept from before)
    # ══════════════════════════════════════════════════════

    def generate(self, result, output_dir=None):
        """Generate JSON forensic report.  Returns the file path."""
        if output_dir is None:
            output_dir = self.reports_dir

        analysis_id = result.get('id', 'unknown')
        report_path = os.path.join(output_dir, f'report_{analysis_id}.json')

        report = {
            'report_title': 'Email Forensic Analysis Report',
            'generated_at': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'case_id': result.get('case_id', ''),
            'examiner': result.get('examiner', 'Analyst'),
            'executive_summary': {
                'verdict': result.get('verdict', 'Unknown'),
                'confidence': result.get('confidence', 0),
                'risk_level': result.get('risk_level', 'low'),
            },
            'evidence': {
                'sha256': result.get('sha256', ''),
                'md5': result.get('md5', ''),
                'source': result.get('source', ''),
            },
            'email_details': {
                'subject': result.get('subject', 'N/A'),
                'sender': result.get('sender', 'N/A'),
                'recipient': result.get('recipient', 'N/A'),
                'date': result.get('date', 'N/A'),
            },
            'authentication': {
                'spf': result.get('spf', 'N/A'),
                'dkim': result.get('dkim', 'N/A'),
                'dmarc': result.get('dmarc', 'N/A'),
            },
            'nlp_analysis': {
                'sentiment': result.get('sentiment', 'Neutral'),
                'sentiment_score': result.get('sentiment_score', 0),
                'urgency': result.get('urgency', 'Low'),
                'manipulation_score': result.get('manipulation_score', 0),
                'suspicious_keywords': result.get('keywords', []),
            },
            'risk_scores': result.get('risk_scores', {}),
            'indicators_of_compromise': result.get('iocs', []),
            'phishing_indicators': result.get('phishing_indicators', []),
            'urls_extracted': result.get('urls', []),
        }

        try:
            with open(report_path, 'w') as f:
                json.dump(report, f, indent=2, default=str)
        except Exception as e:
            print(f"[!] JSON report write error: {e}")

        return report_path

    # ══════════════════════════════════════════════════════
    #  PDF report
    # ══════════════════════════════════════════════════════

    def generate_pdf(self, result, coc_data=None, output_dir=None):
        """
        Generate a full forensic PDF report.

        Parameters
        ----------
        result    : dict   – analysis result from the pipeline
        coc_data  : dict   – chain-of-custody record (optional)
        output_dir: str    – folder (defaults to self.reports_dir)

        Returns the PDF file path.
        """
        if output_dir is None:
            output_dir = self.reports_dir

        analysis_id = result.get('id', 'unknown')
        pdf_path = os.path.join(output_dir,
                                f'forensic_report_{analysis_id}.pdf')

        doc = SimpleDocTemplate(
            pdf_path,
            pagesize=A4,
            leftMargin=20 * mm,
            rightMargin=20 * mm,
            topMargin=25 * mm,
            bottomMargin=20 * mm,
            title=f'Forensic Report – {analysis_id}',
            author=result.get('examiner', 'Analyst')
        )

        styles = self._build_styles()
        story = []

        # ── 1. Title Page ────────────────────────────────
        story += self._title_page(result, styles)
        story.append(PageBreak())

        # ── 2. Table of Contents ─────────────────────────
        story += self._table_of_contents(styles)
        story.append(PageBreak())

        # ── 3. Executive Summary ─────────────────────────
        story += self._executive_summary(result, styles)
        story.append(Spacer(1, 10 * mm))

        # ── 4. Methodology ───────────────────────────────
        story += self._methodology(styles)
        story.append(PageBreak())

        # ── 5. Evidence Inventory ────────────────────────
        story += self._evidence_inventory(result, styles)
        story.append(Spacer(1, 10 * mm))

        # ── 6. Detailed Findings ─────────────────────────
        story += self._detailed_findings(result, styles)
        story.append(PageBreak())

        # ── 7. IOC Table ─────────────────────────────────
        story += self._ioc_section(result, styles)
        story.append(Spacer(1, 10 * mm))

        # ── 8. URL Analysis ──────────────────────────────
        story += self._url_section(result, styles)
        story.append(PageBreak())

        # ── 9. NLP Analysis ──────────────────────────────
        story += self._nlp_section(result, styles)
        story.append(Spacer(1, 10 * mm))

        # ── 10. Chain of Custody ─────────────────────────
        story += self._chain_of_custody(result, coc_data, styles)
        story.append(PageBreak())

        # ── 11. Analyst Certification ────────────────────
        story += self._analyst_certification(result, styles)

        # ── Build ────────────────────────────────────────
        try:
            doc.build(story,
                      onFirstPage=self._header_footer,
                      onLaterPages=self._header_footer)
            print(f"[+] PDF report: {pdf_path}")
        except Exception as e:
            print(f"[!] PDF build error: {e}")
            import traceback
            traceback.print_exc()

        return pdf_path

    # ══════════════════════════════════════════════════════
    #  STYLES
    # ══════════════════════════════════════════════════════

    def _build_styles(self):
        s = getSampleStyleSheet()

        s.add(ParagraphStyle(
            'ReportTitle', fontName='Helvetica-Bold', fontSize=28,
            leading=34, alignment=TA_CENTER, textColor=DARK_BLUE,
            spaceAfter=6 * mm
        ))
        s.add(ParagraphStyle(
            'ReportSubtitle', fontName='Helvetica', fontSize=14,
            leading=18, alignment=TA_CENTER, textColor=MID_GREY,
            spaceAfter=4 * mm
        ))
        s.add(ParagraphStyle(
            'SectionHeading', fontName='Helvetica-Bold', fontSize=16,
            leading=20, textColor=DARK_BLUE, spaceBefore=8 * mm,
            spaceAfter=4 * mm, borderPadding=(0, 0, 2, 0),
            borderWidth=0, borderColor=BLUE
        ))
        s.add(ParagraphStyle(
            'SubHeading', fontName='Helvetica-Bold', fontSize=12,
            leading=15, textColor=DARK_GREY, spaceBefore=5 * mm,
            spaceAfter=2 * mm
        ))
        s.add(ParagraphStyle(
            'BodyText2', fontName='Helvetica', fontSize=10,
            leading=14, textColor=DARK_GREY, alignment=TA_JUSTIFY,
            spaceAfter=3 * mm
        ))
        s.add(ParagraphStyle(
            'SmallMono', fontName='Courier', fontSize=8,
            leading=11, textColor=MID_GREY
        ))
        s.add(ParagraphStyle(
            'CenterBold', fontName='Helvetica-Bold', fontSize=11,
            leading=14, alignment=TA_CENTER, textColor=DARK_BLUE
        ))
        s.add(ParagraphStyle(
            'Footer', fontName='Helvetica', fontSize=7,
            leading=9, textColor=MID_GREY, alignment=TA_CENTER
        ))
        s.add(ParagraphStyle(
            'TOCEntry', fontName='Helvetica', fontSize=11,
            leading=18, textColor=DARK_GREY, leftIndent=10 * mm
        ))
        s.add(ParagraphStyle(
            'VerdictPhishing', fontName='Helvetica-Bold', fontSize=22,
            leading=28, alignment=TA_CENTER, textColor=RED_ACCENT,
            spaceAfter=4 * mm
        ))
        s.add(ParagraphStyle(
            'VerdictLegitimate', fontName='Helvetica-Bold', fontSize=22,
            leading=28, alignment=TA_CENTER, textColor=GREEN_ACC,
            spaceAfter=4 * mm
        ))
        s.add(ParagraphStyle(
            'CertText', fontName='Helvetica', fontSize=10,
            leading=14, textColor=DARK_GREY, alignment=TA_LEFT,
            spaceAfter=3 * mm
        ))
        return s

    # ══════════════════════════════════════════════════════
    #  HEADER / FOOTER drawn on every page
    # ══════════════════════════════════════════════════════

    def _header_footer(self, canvas, doc):
        canvas.saveState()
        w, h = A4

        # Top line
        canvas.setStrokeColor(BLUE)
        canvas.setLineWidth(1.5)
        canvas.line(20 * mm, h - 18 * mm, w - 20 * mm, h - 18 * mm)

        # Header left
        canvas.setFont('Helvetica-Bold', 8)
        canvas.setFillColor(DARK_BLUE)
        canvas.drawString(20 * mm, h - 15 * mm,
                          'EMAIL FORENSICS AI — CONFIDENTIAL')

        # Header right
        canvas.setFont('Helvetica', 8)
        canvas.setFillColor(MID_GREY)
        canvas.drawRightString(w - 20 * mm, h - 15 * mm,
                               f'Generated: '
                               f'{datetime.now().strftime("%Y-%m-%d %H:%M")}')

        # Bottom line
        canvas.setStrokeColor(BLUE)
        canvas.setLineWidth(0.75)
        canvas.line(20 * mm, 14 * mm, w - 20 * mm, 14 * mm)

        # Footer
        canvas.setFont('Helvetica', 7)
        canvas.setFillColor(MID_GREY)
        canvas.drawCentredString(
            w / 2, 9 * mm,
            f'Page {canvas.getPageNumber()}  |  '
            f'This report is computer-generated and intended for '
            f'authorised personnel only.'
        )
        canvas.restoreState()

    # ══════════════════════════════════════════════════════
    #  SECTION BUILDERS
    # ══════════════════════════════════════════════════════

    # ── 1. Title Page ────────────────────────────────────

    def _title_page(self, result, s):
        elements = []
        elements.append(Spacer(1, 35 * mm))

        # Shield icon placeholder (text-based)
        elements.append(Paragraph('🛡️', ParagraphStyle(
            'Icon', fontName='Helvetica', fontSize=48,
            alignment=TA_CENTER, spaceAfter=5 * mm
        )))

        elements.append(Paragraph(
            'EMAIL FORENSIC<br/>ANALYSIS REPORT', s['ReportTitle']))

        elements.append(HRFlowable(
            width='40%', thickness=2, color=BLUE,
            spaceAfter=8 * mm, spaceBefore=2 * mm, hAlign='CENTER'))

        # Meta table
        meta = [
            ['Case ID:', result.get('case_id', 'N/A')],
            ['Analysis ID:', result.get('id', 'N/A')],
            ['Date:', result.get('timestamp', 'N/A')],
            ['Examiner:', result.get('examiner', 'N/A')],
            ['Classification:',
             result.get('verdict', 'Unknown').upper()],
        ]
        t = Table(meta, colWidths=[45 * mm, 90 * mm])
        t.setStyle(TableStyle([
            ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
            ('FONTNAME', (1, 0), (1, -1), 'Helvetica'),
            ('FONTSIZE', (0, 0), (-1, -1), 11),
            ('TEXTCOLOR', (0, 0), (0, -1), MID_GREY),
            ('TEXTCOLOR', (1, 0), (1, -1), DARK_BLUE),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
            ('TOPPADDING', (0, 0), (-1, -1), 6),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ]))
        elements.append(t)

        elements.append(Spacer(1, 20 * mm))

        # Confidentiality notice
        elements.append(HRFlowable(
            width='100%', thickness=0.5, color=MID_GREY,
            spaceAfter=4 * mm, spaceBefore=4 * mm))
        elements.append(Paragraph(
            '<b>CONFIDENTIALITY NOTICE</b><br/>'
            'This document contains confidential information intended '
            'solely for the addressee. Unauthorised review, '
            'dissemination, distribution, or copying is prohibited. '
            'If you have received this in error, please notify the '
            'sender and destroy all copies.',
            ParagraphStyle('Conf', fontName='Helvetica', fontSize=8,
                           leading=11, textColor=MID_GREY,
                           alignment=TA_CENTER)
        ))
        return elements

    # ── 2. Table of Contents ─────────────────────────────

    def _table_of_contents(self, s):
        elements = []
        elements.append(Paragraph('TABLE OF CONTENTS',
                                  s['SectionHeading']))
        elements.append(HRFlowable(
            width='100%', thickness=1, color=BLUE, spaceAfter=6 * mm))

        sections = [
            ('1.', 'Executive Summary'),
            ('2.', 'Methodology'),
            ('3.', 'Evidence Inventory'),
            ('4.', 'Detailed Findings'),
            ('5.', 'Indicators of Compromise'),
            ('6.', 'URL Analysis'),
            ('7.', 'NLP & Behavioural Analysis'),
            ('8.', 'Chain of Custody'),
            ('9.', 'Analyst Certification'),
        ]
        for num, title in sections:
            elements.append(Paragraph(
                f'<b>{num}</b>&nbsp;&nbsp;&nbsp;{title}',
                s['TOCEntry']))

        return elements

    # ── 3. Executive Summary ─────────────────────────────

    def _executive_summary(self, result, s):
        elements = []
        elements.append(Paragraph('1. EXECUTIVE SUMMARY',
                                  s['SectionHeading']))
        elements.append(HRFlowable(
            width='100%', thickness=1, color=BLUE, spaceAfter=4 * mm))

        verdict = result.get('verdict', 'Unknown')
        confidence = result.get('confidence', 0)
        risk = result.get('risk_level', 'low')

        # Verdict display
        if verdict == 'Phishing':
            elements.append(Paragraph(
                f'⚠ VERDICT: {verdict.upper()}',
                s['VerdictPhishing']))
        else:
            elements.append(Paragraph(
                f'✓ VERDICT: {verdict.upper()}',
                s['VerdictLegitimate']))

        # Summary table
        v_color = RED_ACCENT if verdict == 'Phishing' else GREEN_ACC
        risk_color = (RED_ACCENT if risk in ('critical', 'high')
                      else ORANGE_ACC if risk == 'medium'
                      else GREEN_ACC)

        summary_data = [
            ['Metric', 'Result'],
            ['Verdict', verdict.upper()],
            ['Confidence', f'{confidence}%'],
            ['Risk Level', risk.upper()],
            ['Analysis ID', result.get('id', 'N/A')],
            ['Case ID', result.get('case_id', 'N/A')],
            ['Timestamp', result.get('timestamp', 'N/A')],
            ['Evidence Hash (SHA-256)',
             result.get('sha256', 'N/A')[:32] + '…'
             if result.get('sha256') else 'N/A'],
        ]

        t = Table(summary_data, colWidths=[55 * mm, 110 * mm])
        t.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), DARK_BLUE),
            ('TEXTCOLOR', (0, 0), (-1, 0), WHITE),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTNAME', (0, 1), (0, -1), 'Helvetica-Bold'),
            ('FONTNAME', (1, 1), (1, -1), 'Helvetica'),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('BACKGROUND', (0, 1), (-1, -1), LIGHT_GREY),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1),
             [LIGHT_GREY, WHITE]),
            ('GRID', (0, 0), (-1, -1), 0.5, MID_GREY),
            ('TOPPADDING', (0, 0), (-1, -1), 6),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
            ('LEFTPADDING', (0, 0), (-1, -1), 8),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ]))
        elements.append(t)

        elements.append(Spacer(1, 5 * mm))

        # Summary paragraph
        ioc_count = len(result.get('iocs', []))
        indicator_count = len(result.get('phishing_indicators', []))
        url_count = len(result.get('urls', []))

        elements.append(Paragraph(
            f'This forensic analysis examined an email sample and '
            f'determined a classification of <b>{verdict}</b> with '
            f'<b>{confidence}%</b> confidence. '
            f'The overall risk level is assessed as '
            f'<b>{risk.upper()}</b>. '
            f'A total of <b>{ioc_count}</b> indicator(s) of compromise '
            f'and <b>{indicator_count}</b> phishing indicator(s) were '
            f'identified. <b>{url_count}</b> URL(s) were extracted '
            f'from the email body.',
            s['BodyText2']))

        return elements

    # ── 4. Methodology ───────────────────────────────────

    def _methodology(self, s):
        elements = []
        elements.append(Paragraph('2. METHODOLOGY', s['SectionHeading']))
        elements.append(HRFlowable(
            width='100%', thickness=1, color=BLUE, spaceAfter=4 * mm))

        elements.append(Paragraph(
            'The analysis was conducted using the Email Forensics AI '
            'platform, which implements a six-stage forensic pipeline '
            'designed in accordance with NIST SP 800-86 guidelines for '
            'digital evidence handling and the ACPO principle of '
            'non-modification of original evidence.',
            s['BodyText2']))

        stages = [
            ['Stage', 'Module', 'Description'],
            ['1', 'Evidence Acquisition',
             'Cryptographic hashing (MD5, SHA-1, SHA-256), '
             'original evidence preservation, working copy creation, '
             'chain-of-custody initialisation.'],
            ['2', 'Feature Extraction',
             'Email header parsing (RFC 5322), NLP sentiment analysis '
             '(VADER), urgency keyword scanning, URL extraction, '
             'authentication header analysis (SPF/DKIM/DMARC).'],
            ['3', 'ML Classification',
             'Ensemble classifier: (1) Naive Bayes with TF-IDF '
             'vectorisation for text classification, '
             '(2) Random Forest on 28 structural features, '
             '(3) URL pattern heuristic scoring. Weighted fusion '
             'produces final verdict and confidence.'],
            ['4', 'IOC Analysis',
             'Indicator of Compromise extraction: suspicious URLs, '
             'IP addresses, spoofed domains, brand impersonation, '
             'social-engineering pattern matching, '
             'multi-factor risk scoring.'],
            ['5', 'Report Generation',
             'Automated compilation of forensic findings into '
             'structured JSON and PDF reports.'],
            ['6', 'Audit & Integrity',
             'Per-stage MD5 + SHA-256 hashing of evidence and outputs, '
             'tamper detection via hash verification, chain-of-custody '
             'JSON record, timestamped audit trail.'],
        ]

        t = Table(stages, colWidths=[14 * mm, 38 * mm, 113 * mm])
        t.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), DARK_BLUE),
            ('TEXTCOLOR', (0, 0), (-1, 0), WHITE),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTNAME', (0, 1), (-1, -1), 'Helvetica'),
            ('FONTSIZE', (0, 0), (-1, -1), 9),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1),
             [LIGHT_GREY, WHITE]),
            ('GRID', (0, 0), (-1, -1), 0.5, MID_GREY),
            ('TOPPADDING', (0, 0), (-1, -1), 6),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
            ('LEFTPADDING', (0, 0), (-1, -1), 6),
            ('VALIGN', (0, 0), (-1, -1), 'TOP'),
            ('ALIGN', (0, 0), (0, -1), 'CENTER'),
        ]))
        elements.append(t)

        elements.append(Spacer(1, 4 * mm))
        elements.append(Paragraph(
            'Evidence integrity is verified at every stage by '
            'recomputing MD5 and SHA-256 hashes of the original '
            'evidence and comparing them against the reference values '
            'established during acquisition. Any discrepancy triggers '
            'a <b>TAMPER_DETECTED</b> flag in the audit trail.',
            s['BodyText2']))

        return elements

    # ── 5. Evidence Inventory ────────────────────────────

    def _evidence_inventory(self, result, s):
        elements = []
        elements.append(Paragraph('3. EVIDENCE INVENTORY',
                                  s['SectionHeading']))
        elements.append(HRFlowable(
            width='100%', thickness=1, color=BLUE, spaceAfter=4 * mm))

        sha = result.get('sha256', 'N/A')
        md5 = result.get('md5', 'N/A')
        integrity = result.get('evidence_integrity', 'N/A')

        data = [
            ['Property', 'Value'],
            ['Source', result.get('source', 'N/A')],
            ['Subject', self._safe(result.get('subject', 'N/A'))],
            ['From', self._safe(result.get('sender', 'N/A'))],
            ['To', self._safe(result.get('recipient', 'N/A'))],
            ['Date', result.get('date', 'N/A')],
            ['SHA-256', sha],
            ['MD5', md5],
            ['Evidence Integrity', integrity],
        ]

        t = Table(data, colWidths=[40 * mm, 125 * mm])
        t.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), DARK_BLUE),
            ('TEXTCOLOR', (0, 0), (-1, 0), WHITE),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTNAME', (0, 1), (0, -1), 'Helvetica-Bold'),
            ('FONTNAME', (1, 1), (1, -1), 'Courier'),
            ('FONTSIZE', (0, 0), (-1, -1), 9),
            ('FONTSIZE', (1, 6), (1, 7), 7),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1),
             [LIGHT_GREY, WHITE]),
            ('GRID', (0, 0), (-1, -1), 0.5, MID_GREY),
            ('TOPPADDING', (0, 0), (-1, -1), 5),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 5),
            ('LEFTPADDING', (0, 0), (-1, -1), 6),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ]))
        elements.append(t)

        # Authentication
        elements.append(Paragraph('Email Authentication',
                                  s['SubHeading']))
        auth_data = [
            ['Check', 'Result'],
            ['SPF', result.get('spf', 'N/A')],
            ['DKIM', result.get('dkim', 'N/A')],
            ['DMARC', result.get('dmarc', 'N/A')],
        ]
        at = Table(auth_data, colWidths=[40 * mm, 50 * mm])
        at.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), DARK_BLUE),
            ('TEXTCOLOR', (0, 0), (-1, 0), WHITE),
            ('FONTNAME', (0, 0), (-1, -1), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 9),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1),
             [LIGHT_GREY, WHITE]),
            ('GRID', (0, 0), (-1, -1), 0.5, MID_GREY),
            ('TOPPADDING', (0, 0), (-1, -1), 5),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 5),
            ('LEFTPADDING', (0, 0), (-1, -1), 6),
        ]))
        elements.append(at)

        return elements

    # ── 6. Detailed Findings ─────────────────────────────

    def _detailed_findings(self, result, s):
        elements = []
        elements.append(Paragraph('4. DETAILED FINDINGS',
                                  s['SectionHeading']))
        elements.append(HRFlowable(
            width='100%', thickness=1, color=BLUE, spaceAfter=4 * mm))

        # Risk scores
        risk_scores = result.get('risk_scores', {})
        if risk_scores:
            elements.append(Paragraph('Risk Score Breakdown',
                                      s['SubHeading']))
            rs_data = [['Category', 'Score', 'Assessment']]
            for cat, score in risk_scores.items():
                if isinstance(score, (int, float)):
                    level = ('CRITICAL' if score >= 70
                             else 'HIGH' if score >= 50
                             else 'MEDIUM' if score >= 25
                             else 'LOW')
                    rs_data.append([cat, f'{score}%', level])

            rt = Table(rs_data, colWidths=[55 * mm, 30 * mm, 30 * mm])
            rt.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), DARK_BLUE),
                ('TEXTCOLOR', (0, 0), (-1, 0), WHITE),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('FONTNAME', (0, 1), (-1, -1), 'Helvetica'),
                ('FONTSIZE', (0, 0), (-1, -1), 9),
                ('ROWBACKGROUNDS', (0, 1), (-1, -1),
                 [LIGHT_GREY, WHITE]),
                ('GRID', (0, 0), (-1, -1), 0.5, MID_GREY),
                ('TOPPADDING', (0, 0), (-1, -1), 5),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 5),
                ('LEFTPADDING', (0, 0), (-1, -1), 6),
                ('ALIGN', (1, 0), (2, -1), 'CENTER'),
            ]))
            elements.append(rt)
            elements.append(Spacer(1, 4 * mm))

        # Phishing indicators
        indicators = result.get('phishing_indicators', [])
        if indicators:
            elements.append(Paragraph('Phishing Indicators Detected',
                                      s['SubHeading']))
            for i, ind in enumerate(indicators, 1):
                elements.append(Paragraph(
                    f'<b>{i}.</b>&nbsp;&nbsp;{self._safe(ind)}',
                    s['BodyText2']))
        else:
            elements.append(Paragraph(
                'No phishing indicators were detected.',
                s['BodyText2']))

        return elements

    # ── 7. IOCs ──────────────────────────────────────────

    def _ioc_section(self, result, s):
        elements = []
        elements.append(Paragraph(
            '5. INDICATORS OF COMPROMISE (IOCs)',
            s['SectionHeading']))
        elements.append(HRFlowable(
            width='100%', thickness=1, color=BLUE, spaceAfter=4 * mm))

        iocs = result.get('iocs', [])
        if not iocs:
            elements.append(Paragraph(
                'No indicators of compromise were identified during '
                'this analysis.', s['BodyText2']))
            return elements

        ioc_data = [['#', 'Type', 'Value', 'Severity', 'Description']]
        for i, ioc in enumerate(iocs, 1):
            if isinstance(ioc, dict):
                ioc_data.append([
                    str(i),
                    ioc.get('type', 'N/A'),
                    self._safe(
                        self._truncate(ioc.get('value', ''), 40)),
                    ioc.get('severity', 'N/A').upper(),
                    self._safe(
                        self._truncate(ioc.get('description', ''), 45))
                ])

        if len(ioc_data) > 1:
            it = Table(ioc_data,
                       colWidths=[8*mm, 18*mm, 55*mm, 20*mm, 64*mm])
            it.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), DARK_BLUE),
                ('TEXTCOLOR', (0, 0), (-1, 0), WHITE),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('FONTNAME', (0, 1), (-1, -1), 'Helvetica'),
                ('FONTSIZE', (0, 0), (-1, -1), 8),
                ('ROWBACKGROUNDS', (0, 1), (-1, -1),
                 [LIGHT_GREY, WHITE]),
                ('GRID', (0, 0), (-1, -1), 0.5, MID_GREY),
                ('TOPPADDING', (0, 0), (-1, -1), 4),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
                ('LEFTPADDING', (0, 0), (-1, -1), 4),
                ('ALIGN', (0, 0), (0, -1), 'CENTER'),
                ('ALIGN', (3, 0), (3, -1), 'CENTER'),
                ('VALIGN', (0, 0), (-1, -1), 'TOP'),
            ]))
            elements.append(it)

        return elements

    # ── 8. URL Analysis ──────────────────────────────────

    def _url_section(self, result, s):
        elements = []
        elements.append(Paragraph('6. URL ANALYSIS',
                                  s['SectionHeading']))
        elements.append(HRFlowable(
            width='100%', thickness=1, color=BLUE, spaceAfter=4 * mm))

        urls = result.get('urls', [])
        if not urls:
            elements.append(Paragraph(
                'No URLs were found in the email body.',
                s['BodyText2']))
            return elements

        elements.append(Paragraph(
            f'<b>{len(urls)}</b> URL(s) were extracted from the '
            f'email content.', s['BodyText2']))

        url_data = [['#', 'URL', 'Status', 'Notes']]
        for i, u in enumerate(urls, 1):
            if isinstance(u, dict):
                status = 'SUSPICIOUS' if u.get('suspicious') else 'OK'
                url_data.append([
                    str(i),
                    self._safe(self._truncate(u.get('url', ''), 55)),
                    status,
                    self._safe(u.get('note', '-'))
                ])
            else:
                url_data.append([str(i), self._safe(
                    self._truncate(str(u), 55)), '—', '-'])

        ut = Table(url_data,
                   colWidths=[8*mm, 85*mm, 25*mm, 47*mm])
        ut.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), DARK_BLUE),
            ('TEXTCOLOR', (0, 0), (-1, 0), WHITE),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTNAME', (0, 1), (-1, -1), 'Courier'),
            ('FONTSIZE', (0, 0), (-1, -1), 7),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1),
             [LIGHT_GREY, WHITE]),
            ('GRID', (0, 0), (-1, -1), 0.5, MID_GREY),
            ('TOPPADDING', (0, 0), (-1, -1), 4),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
            ('LEFTPADDING', (0, 0), (-1, -1), 4),
            ('ALIGN', (0, 0), (0, -1), 'CENTER'),
            ('ALIGN', (2, 0), (2, -1), 'CENTER'),
            ('VALIGN', (0, 0), (-1, -1), 'TOP'),
        ]))
        elements.append(ut)

        return elements

    # ── 9. NLP Analysis ──────────────────────────────────

    def _nlp_section(self, result, s):
        elements = []
        elements.append(Paragraph(
            '7. NLP &amp; BEHAVIOURAL ANALYSIS',
            s['SectionHeading']))
        elements.append(HRFlowable(
            width='100%', thickness=1, color=BLUE, spaceAfter=4 * mm))

        nlp_data = [
            ['Metric', 'Value'],
            ['Sentiment', result.get('sentiment', 'Neutral')],
            ['Sentiment Score',
             str(result.get('sentiment_score', 0))],
            ['Urgency Level', result.get('urgency', 'Low')],
            ['Manipulation Score',
             f'{result.get("manipulation_score", 0)}/10'],
        ]

        nt = Table(nlp_data, colWidths=[50 * mm, 60 * mm])
        nt.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), DARK_BLUE),
            ('TEXTCOLOR', (0, 0), (-1, 0), WHITE),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTNAME', (0, 1), (0, -1), 'Helvetica-Bold'),
            ('FONTNAME', (1, 1), (1, -1), 'Helvetica'),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1),
             [LIGHT_GREY, WHITE]),
            ('GRID', (0, 0), (-1, -1), 0.5, MID_GREY),
            ('TOPPADDING', (0, 0), (-1, -1), 5),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 5),
            ('LEFTPADDING', (0, 0), (-1, -1), 6),
        ]))
        elements.append(nt)

        # Keywords
        keywords = result.get('keywords', [])
        if keywords:
            elements.append(Spacer(1, 4 * mm))
            elements.append(Paragraph('Suspicious Keywords Detected',
                                      s['SubHeading']))
            kw_str = ', &nbsp;'.join(
                [f'<b>{self._safe(k)}</b>' for k in keywords])
            elements.append(Paragraph(kw_str, s['BodyText2']))

        return elements

    # ── 10. Chain of Custody ─────────────────────────────

    def _chain_of_custody(self, result, coc_data, s):
        elements = []
        elements.append(Paragraph('8. CHAIN OF CUSTODY',
                                  s['SectionHeading']))
        elements.append(HRFlowable(
            width='100%', thickness=1, color=BLUE, spaceAfter=4 * mm))

        elements.append(Paragraph(
            'The following table documents the chain-of-custody '
            'record for this evidence, including hash verification '
            'at each pipeline stage.', s['BodyText2']))

        if coc_data and coc_data.get('stages'):
            coc_table = [['Stage', 'Name', 'Time',
                          'Evidence MD5', 'Integrity']]
            for stage in coc_data['stages']:
                coc_table.append([
                    str(stage.get('stage', '?')),
                    stage.get('name', 'N/A'),
                    stage.get('timestamp', 'N/A'),
                    stage.get('evidence_hash_md5', 'N/A')[:16] + '…',
                    stage.get('integrity_status', 'N/A')
                ])

            ct = Table(coc_table,
                       colWidths=[14*mm, 38*mm, 38*mm, 40*mm, 35*mm])
            ct.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), DARK_BLUE),
                ('TEXTCOLOR', (0, 0), (-1, 0), WHITE),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('FONTNAME', (0, 1), (-1, -1), 'Helvetica'),
                ('FONTSIZE', (0, 0), (-1, -1), 8),
                ('ROWBACKGROUNDS', (0, 1), (-1, -1),
                 [LIGHT_GREY, WHITE]),
                ('GRID', (0, 0), (-1, -1), 0.5, MID_GREY),
                ('TOPPADDING', (0, 0), (-1, -1), 4),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
                ('LEFTPADDING', (0, 0), (-1, -1), 4),
                ('ALIGN', (0, 0), (0, -1), 'CENTER'),
                ('ALIGN', (4, 0), (4, -1), 'CENTER'),
                ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ]))
            elements.append(ct)

            elements.append(Spacer(1, 4 * mm))

            # Summary
            tamper = coc_data.get('tamper_detected', False)
            elements.append(Paragraph(
                f'<b>Finalized:</b> '
                f'{coc_data.get("finalized_at", "N/A")}<br/>'
                f'<b>All integrity checks passed:</b> '
                f'{"YES ✓" if not tamper else "NO — TAMPER DETECTED ✗"}'
                f'<br/>'
                f'<b>Total stages verified:</b> '
                f'{coc_data.get("total_stages_completed", "N/A")}',
                s['BodyText2']))

        else:
            # No CoC data — show basic hash info
            elements.append(Paragraph(
                'Detailed chain-of-custody stage records are not '
                'available for this analysis. Basic evidence hashes '
                'are listed below.', s['BodyText2']))

            hash_data = [
                ['Algorithm', 'Hash Value'],
                ['SHA-256', result.get('sha256', 'N/A')],
                ['MD5', result.get('md5', 'N/A')],
            ]
            ht = Table(hash_data, colWidths=[30 * mm, 135 * mm])
            ht.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), DARK_BLUE),
                ('TEXTCOLOR', (0, 0), (-1, 0), WHITE),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('FONTNAME', (1, 1), (1, -1), 'Courier'),
                ('FONTSIZE', (0, 0), (-1, -1), 8),
                ('GRID', (0, 0), (-1, -1), 0.5, MID_GREY),
                ('TOPPADDING', (0, 0), (-1, -1), 5),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 5),
                ('LEFTPADDING', (0, 0), (-1, -1), 6),
            ]))
            elements.append(ht)

        return elements

    # ── 11. Analyst Certification ────────────────────────

    def _analyst_certification(self, result, s):
        elements = []
        elements.append(Paragraph('9. ANALYST CERTIFICATION',
                                  s['SectionHeading']))
        elements.append(HRFlowable(
            width='100%', thickness=1, color=BLUE, spaceAfter=6 * mm))

        examiner = result.get('examiner', 'Analyst')
        case_id = result.get('case_id', 'N/A')
        analysis_id = result.get('id', 'N/A')
        timestamp = result.get('timestamp', 'N/A')

        elements.append(Paragraph(
            f'I, <b>{self._safe(examiner)}</b>, hereby certify that:',
            s['CertText']))

        certifications = [
            'The analysis documented in this report was conducted '
            'using the Email Forensics AI platform following '
            'established digital forensics methodologies.',

            'The original evidence was preserved without '
            'modification. All analysis was performed on working '
            'copies.',

            'Cryptographic hash values (MD5 and SHA-256) were '
            'computed at evidence acquisition and verified at every '
            'subsequent stage of the forensic pipeline to ensure '
            'evidence integrity.',

            'The findings, opinions, and conclusions stated in this '
            'report are based on the evidence examined and the '
            'analytical methods employed, and are rendered to a '
            'reasonable degree of scientific certainty.',

            'This report is an accurate and complete representation '
            'of the analysis performed and the results obtained.',
        ]

        for i, cert in enumerate(certifications, 1):
            elements.append(Paragraph(
                f'<b>{i}.</b>&nbsp;&nbsp;{cert}', s['CertText']))

        elements.append(Spacer(1, 12 * mm))

        # Signature block
        sig_data = [
            ['', ''],
            ['Analyst Name:', examiner],
            ['Case Reference:', case_id],
            ['Analysis ID:', analysis_id],
            ['Date of Analysis:', timestamp],
            ['Date of Report:',
             datetime.now().strftime('%Y-%m-%d %H:%M:%S')],
            ['', ''],
            ['Signature:', '________________________________'],
        ]

        st = Table(sig_data, colWidths=[40 * mm, 90 * mm])
        st.setStyle(TableStyle([
            ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
            ('FONTNAME', (1, 0), (1, -1), 'Helvetica'),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('TEXTCOLOR', (0, 0), (0, -1), MID_GREY),
            ('TEXTCOLOR', (1, 0), (1, -1), DARK_BLUE),
            ('TOPPADDING', (0, 0), (-1, -1), 5),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 5),
            ('LINEBELOW', (0, 0), (-1, 0), 1, BLUE),
            ('LINEABOVE', (0, -1), (-1, -1), 0.5, MID_GREY),
        ]))
        elements.append(st)

        elements.append(Spacer(1, 15 * mm))

        # End notice
        elements.append(HRFlowable(
            width='100%', thickness=1, color=BLUE,
            spaceAfter=4 * mm, spaceBefore=4 * mm))
        elements.append(Paragraph(
            '— END OF REPORT —', s['CenterBold']))

        return elements

    # ══════════════════════════════════════════════════════
    #  UTILITIES
    # ══════════════════════════════════════════════════════

    @staticmethod
    def _safe(text):
        """Escape XML-unsafe characters for ReportLab Paragraphs."""
        if not text:
            return 'N/A'
        return (str(text)
                .replace('&', '&amp;')
                .replace('<', '&lt;')
                .replace('>', '&gt;'))

    @staticmethod
    def _truncate(text, max_len):
        if not text:
            return ''
        text = str(text)
        if len(text) > max_len:
            return text[:max_len - 1] + '…'
        return text