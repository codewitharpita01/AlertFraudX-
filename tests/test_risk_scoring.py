"""Unit and integration tests for hybrid risk scoring, explainability, and XSS safety."""

import pytest

from src.config import MANDATORY_DISCLAIMER
from src.models.predictor import FraudPredictor, score_to_risk_level


@pytest.fixture(scope="module")
def predictor() -> FraudPredictor:
    return FraudPredictor()


def test_score_to_risk_level_thresholds():
    assert score_to_risk_level(0) == "LOW"
    assert score_to_risk_level(34) == "LOW"
    assert score_to_risk_level(35) == "MEDIUM"
    assert score_to_risk_level(64) == "MEDIUM"
    assert score_to_risk_level(65) == "HIGH"
    assert score_to_risk_level(100) == "HIGH"


def test_scam_categories_detected_with_high_risk(predictor: FraudPredictor):
    fake_job = (
        "Congratulations! Shortlisted for Data Entry at TCS Global HR. "
        "Pay refundable registration fee Rs 499 today: https://naukri-offer-desk.online/register"
    )
    r_job = predictor.analyze_message(fake_job)
    assert r_job.risk_level == "HIGH"
    assert r_job.risk_score >= 65
    assert MANDATORY_DISCLAIMER in r_job.disclaimer

    task_scam = (
        "Ghar baithe roz Rs 5,000 kamao! Like YouTube videos and join Telegram @daily_task_pay. "
        "Deposit Rs 799 for VIP merchant order task to withdraw commission."
    )
    r_task = predictor.analyze_message(task_scam)
    assert r_task.risk_level == "HIGH"
    assert r_task.category == "task_scam"

    govt_scam = (
        "Badhai ho! PM Vidya Lakshmi Scholership Rs 25,000 approved. "
        "Turant Aadhaar, PAN aur OTP bheje https://sch0larships-gov-in.xyz/claim"
    )
    r_govt = predictor.analyze_message(govt_scam)
    assert r_govt.risk_level == "HIGH"
    assert r_govt.category == "scholarship_govt"
    assert len(r_govt.warning_signs) >= 2

    intern_scam = (
        "Congratulations! You have been selected for the Google AI/ML Internship 2026. "
        "You will receive a monthly stipend of ₹25,000. To confirm your internship, "
        "complete your registration by paying ₹999. The last date for confirmation is today."
    )
    r_intern = predictor.analyze_message(intern_scam)
    assert r_intern.risk_level in {"MEDIUM", "HIGH"}
    assert r_intern.category == "fake_job"
    assert any(s.code == "ADVANCE_FEE" for s in r_intern.warning_signs)


def test_legitimate_hard_negatives_stay_low_risk(predictor: FraudPredictor):
    otp_alert = (
        "SBI: 482910 is your OTP for online transaction of Rs 1,200. "
        "NEVER share this OTP with anyone including bank staff."
    )
    r_otp = predictor.analyze_message(otp_alert)
    assert r_otp.risk_level == "LOW"
    assert r_otp.category == "legitimate"

    official_notice = (
        "Official Notice: National Scholarship Portal applications are open. "
        "Apply only through https://scholarships.gov.in/. No fee required."
    )
    r_gov = predictor.analyze_message(official_notice)
    assert r_gov.risk_level == "LOW"
    assert r_gov.category == "legitimate"

    offer_letter = (
        "Subject: Employment Offer Letter - Junior Data Analyst. "
        "Based on your qualifications and interview performance, we are pleased to offer you "
        "full-time employment. Annual CTC: Rs 3,60,000. Working Days: Monday to Friday. "
        "Monthly payroll policies apply. Email: hr@example.com"
    )
    r_offer = predictor.analyze_message(offer_letter)
    assert r_offer.risk_level == "LOW"
    assert r_offer.category == "legitimate"


def test_html_highlighting_escapes_script_tags(predictor: FraudPredictor):
    xss_msg = "<script>alert('xss')</script> Urgent KYC pending! Verify OTP at http://192.168.1.5/kyc"
    res = predictor.analyze_message(xss_msg)
    assert "<script>" not in res.highlighted_html
    assert "&lt;script&gt;" in res.highlighted_html


def test_standalone_url_predictions(predictor: FraudPredictor):
    safe_u = predictor.analyze_url("https://scholarships.gov.in/")
    assert safe_u.risk_level == "LOW"

    phish_u = predictor.analyze_url("https://sch0larships-gov.in.verify.xyz/claim")
    assert phish_u.risk_level == "HIGH"
    assert phish_u.impersonated_domain is not None
