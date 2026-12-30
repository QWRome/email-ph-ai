import unittest

from modules.module3_classifier import EmailClassifier


class EmailClassifierTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.classifier = EmailClassifier()

    def test_suspicious_email_with_failed_authentication_is_phishing(self):
        email_text = (
            "From: security@example.test\n"
            "To: analyst@example.test\n"
            "Subject: Urgent account verification\n"
            "Date: Mon, 1 Jan 2024 12:00:00 +0000\n"
            "Authentication-Results: mx.example.test; "
            "spf=fail; dkim=fail; dmarc=fail\n\n"
            "Please verify your password immediately at "
            "http://192.0.2.1/login."
        )

        result = self.classifier.classify(email_text)

        self.assertEqual(self.classifier.config['threshold'], 0.39)
        self.assertEqual(result['verdict'], 'Phishing')
        self.assertGreaterEqual(result['ensemble_score'], 0.39)


if __name__ == '__main__':
    unittest.main()
