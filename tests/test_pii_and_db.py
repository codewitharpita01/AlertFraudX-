"""Unit tests for PII masking and parameterized SQLite history CRUD."""

from pathlib import Path

from src.database.history_db import (
    clear_history,
    delete_record,
    fetch_history,
    get_dashboard_stats,
    save_analysis,
)
from src.database.pii_masker import mask_sensitive_data


def test_pii_masker_redacts_sensitive_indian_identifiers():
    raw = (
        "Contact +91 9876543210 or user.test@gmail.com. "
        "Aadhaar 1234 5678 9012, PAN ABCDE1234F, card 4111222233334444, OTP is 482910."
    )
    masked = mask_sensitive_data(raw)
    assert "9876543210" not in masked
    assert "user.test@gmail.com" not in masked
    assert "1234 5678 9012" not in masked
    assert "ABCDE1234F" not in masked
    assert "4111222233334444" not in masked
    assert "482910" not in masked
    assert "[PHONE-MASKED]" in masked
    assert "[EMAIL-MASKED]" in masked
    assert "[AADHAAR-MASKED]" in masked
    assert "[PAN-MASKED]" in masked
    assert "[OTP-MASKED]" in masked


def test_sqlite_history_crud_masking_and_sql_injection_safety(tmp_path: Path):
    db_file = tmp_path / "test_history.db"

    row_id = save_analysis(
        input_type="message",
        raw_input="Share Aadhaar 1234-5678-9012 and OTP 998877 to +91 9876543210",
        risk_score=92,
        risk_level="HIGH",
        category="scholarship_govt",
        category_display="Fake Scholarship / Govt Scheme Scam",
        confidence=0.95,
        warning_signs=[{"code": "CREDENTIAL_HARVEST", "label": "Credential Harvest", "severity": "HIGH"}],
        db_path=db_file,
    )
    assert row_id >= 1

    df = fetch_history(db_path=db_file)
    assert len(df) == 1
    saved_text = df.iloc[0]["masked_input"]
    assert "9876543210" not in saved_text
    assert "998877" not in saved_text
    assert "1234-5678-9012" not in saved_text

    # Parameterized query resists SQL injection strings safely
    inj_df = fetch_history(risk_level="HIGH' OR '1'='1", db_path=db_file)
    assert inj_df.empty

    stats = get_dashboard_stats(db_path=db_file)
    assert stats["total_scans"] == 1
    assert stats["risk_counts"]["HIGH"] == 1

    assert delete_record(row_id, db_path=db_file) is True
    assert fetch_history(db_path=db_file).empty

    save_analysis(
        input_type="url",
        raw_input="https://scholarships.gov.in/",
        risk_score=14,
        risk_level="LOW",
        category="legitimate",
        category_display="Legitimate / Safe Message",
        confidence=0.76,
        warning_signs=[],
        db_path=db_file,
    )
    assert clear_history(db_path=db_file) == 1
    assert fetch_history(db_path=db_file).empty
