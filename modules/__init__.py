"""
Email Forensics AI - Modules Package
Provides forensic analysis pipeline for email investigation.
"""

from .module1_acquisition import EmailAcquisition
from .module2_feature_extraction import FeatureExtractor
from .module3_classifier import EmailClassifier
from .module4_indicators import IndicatorAnalyzer
from .module5_reporting import ReportGenerator
from .module6_audit import AuditLogger


"""
from .module1_acquisition import EvidenceAcquisition # module1_acquisition.py defines EvidenceAcquisition class but it cant be imported in modules/__init__.py due to circular import issues. So we import it using relative import syntax here.
# Changed to match actual class name in module1_acquisition.py
from .module2_feature_extraction import FeatureExtractor
from .module3_classifier import PhishingClassifier
from .module4_indicators import ForensicIndicators # Changed to match actual class name in module4_indicators.py
from .module5_reporting import ForensicReporter
from .module6_audit import AuditLogger
# Note: The above imports assume that the class names in the respective modules match those used here. Adjust if necessary.

__all__ = [
    'EvidenceAcquisition',
    'FeatureExtractor',
    'PhishingClassifier',
    'ForensicIndicators',
    'ForensicReporter',
    'AuditLogger'
]

__version__ = "1.0.0"
"""