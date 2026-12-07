# AlertFraudX System Architecture

## 1. End-to-End Pipeline

1. **Input Validation (`src/preprocessing/text_cleaner.py`, `src/features/url_features.py`)**:
   - Rejects empty strings, inputs shorter than 5 characters, oversized messages (`> 5000` chars) or URLs (`> 2048` chars), control characters, and unsafe URI schemes (`javascript:`, `data:`, `file:`, `vbscript:`).
2. **Feature & Signal Extraction**:
   - **NLP Vectorizer:** `FeatureUnion` combining Word TF-IDF `(1, 2)` and Character `char_wb` TF-IDF `(3, 5)` for typo, leetspeak, and Hinglish robustness.
   - **Deterministic Warning Rules (`src/features/warning_rules.py`):** 8 English + Hinglish fraud-pattern rules (`ADVANCE_FEE`, `TASK_SCAM_PATTERN`, `UNREALISTIC_OFFER`, `URGENCY_PRESSURE`, `ACCOUNT_SUSPENSION_LURE`, `GOVT_SCHOLARSHIP_LURE`, `TELEGRAM_WHATSAPP_REDIRECT`, `CREDENTIAL_HARVEST`) with a safe-negation guard so legitimate OTP security notices (`"NEVER share this OTP"`) do not trigger false alarms.
   - **Lexical URL Inspector (`src/features/url_features.py`):** Extracts 18 lexical features (`url_length`, `hostname_length`, `path_length`, `num_dots`, `num_hyphens`, `num_digits`, `digit_ratio`, `num_subdomains`, `num_query_params`, `has_at_symbol`, `is_https`, `has_ip_host`, `has_punycode`, `is_shortener`, `suspicious_tld`, `suspicious_keyword_count`, `typosquat_similarity`, `special_char_count`) without making any outbound network call.
3. **Hybrid Risk Scoring (`src/models/predictor.py`)**:
   - **Messages with embedded URLs:** `raw_risk = 0.60 * P_scam_ml + 0.25 * R_rules + 0.15 * P_url_max`
   - **Messages without URLs:** `raw_risk = 0.70 * P_scam_ml + 0.30 * R_rules`
   - **Standalone URLs:** `raw_risk = 0.60 * P_url_ml + 0.40 * R_url_rules`
   - **Thresholds (`0–100`):**
     - `0–34`: `LOW` (`SAFE` badge in UI)
     - `35–64`: `MEDIUM` (`SUSPICIOUS` badge in UI)
     - `65–100`: `HIGH` (`HIGH RISK` badge in UI)
4. **Explainability (`src/explain/explainer.py`, `src/explain/recommendations.py`)**:
   - Computes per-token differential log-likelihood contributions from the trained model, escapes user HTML first (`html.escape`) to prevent XSS, highlights triggered spans, and returns India-specific safety recommendations (`cybercrime.gov.in`, helpline `1930`).
5. **Privacy & Storage (`src/database/pii_masker.py`, `src/database/history_db.py`)**:
   - Masks emails, PANs, card/bank numbers, 12-digit Aadhaar, 10-digit Indian phone numbers, and OTPs before writing to SQLite via parameterized queries (`?` placeholders). Supports an optional Privacy Mode toggle (`Don't save to history`).
