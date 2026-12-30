from functools import lru_cache

from modules.module3_classifier import EmailClassifier


@lru_cache(maxsize=1)
def _get_classifier():
    return EmailClassifier()


def predict_email(raw_email_text):
    result = _get_classifier().classify(raw_email_text)
    return "PHISHING" if result['verdict'] == 'Phishing' else "SAFE"


if __name__ == "__main__":
    test_email = """
    Subject: Urgent: Account Verification Required
    Dear user, your password expires in 24 hours.
    Please click http://secure-login-check.com to update.
    """

    print(f"Analyzing email...\nResult: {predict_email(test_email)}")
