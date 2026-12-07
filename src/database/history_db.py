"""Parameterized SQLite history persistence for AlertFraudX with PII masking."""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

import pandas as pd

from src.config import DB_PATH
from src.database.pii_masker import mask_sensitive_data

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS analysis_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    input_type TEXT NOT NULL,
    masked_input TEXT NOT NULL,
    risk_score INTEGER NOT NULL,
    risk_level TEXT NOT NULL,
    category TEXT NOT NULL,
    category_display TEXT NOT NULL,
    confidence REAL NOT NULL,
    warning_signs_json TEXT NOT NULL
);
"""


@contextmanager
def _connect(db_path: Path = DB_PATH) -> Iterator[sqlite3.Connection]:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        yield conn
    finally:
        conn.close()


def init_db(db_path: Path = DB_PATH) -> None:
    """Create analysis_history table if it does not exist."""
    with _connect(db_path) as conn:
        conn.execute(SCHEMA_SQL)
        conn.commit()


def save_analysis(
    input_type: str,
    raw_input: str,
    risk_score: int,
    risk_level: str,
    category: str,
    category_display: str,
    confidence: float,
    warning_signs: List[Dict[str, str]],
    db_path: Path = DB_PATH,
) -> int:
    """Mask PII in raw_input and insert analysis record using parameterized SQL."""
    init_db(db_path)
    masked = mask_sensitive_data(raw_input)
    created_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    signs_json = json.dumps(warning_signs, ensure_ascii=False)

    with _connect(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO analysis_history (
                created_at, input_type, masked_input, risk_score, risk_level,
                category, category_display, confidence, warning_signs_json
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                created_at,
                input_type,
                masked,
                int(risk_score),
                risk_level,
                category,
                category_display,
                float(confidence),
                signs_json,
            ),
        )
        conn.commit()
        return int(cursor.lastrowid)


def fetch_history(
    risk_level: Optional[str] = None,
    category: Optional[str] = None,
    input_type: Optional[str] = None,
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    limit: int = 200,
    db_path: Path = DB_PATH,
) -> pd.DataFrame:
    """Query filtered history records safely with parameterized SQL."""
    init_db(db_path)
    clauses: List[str] = []
    params: List[Any] = []

    if risk_level and risk_level != "ALL":
        clauses.append("risk_level = ?")
        params.append(risk_level)
    if category and category != "ALL":
        clauses.append("category = ?")
        params.append(category)
    if input_type and input_type != "ALL":
        clauses.append("input_type = ?")
        params.append(input_type)
    if date_from:
        clauses.append("substr(created_at, 1, 10) >= ?")
        params.append(date_from)
    if date_to:
        clauses.append("substr(created_at, 1, 10) <= ?")
        params.append(date_to)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    query = f"""
        SELECT id, created_at, input_type, masked_input, risk_score, risk_level,
               category, category_display, confidence, warning_signs_json
        FROM analysis_history
        {where_sql}
        ORDER BY id DESC
        LIMIT ?
    """
    params.append(int(limit))

    with _connect(db_path) as conn:
        df = pd.read_sql_query(query, conn, params=params)
    return df


def delete_record(record_id: int, db_path: Path = DB_PATH) -> bool:
    """Delete a single history entry by ID."""
    init_db(db_path)
    with _connect(db_path) as conn:
        cur = conn.execute("DELETE FROM analysis_history WHERE id = ?", (int(record_id),))
        conn.commit()
        return cur.rowcount > 0


def clear_history(db_path: Path = DB_PATH) -> int:
    """Remove all saved analysis history records."""
    init_db(db_path)
    with _connect(db_path) as conn:
        cur = conn.execute("DELETE FROM analysis_history")
        conn.commit()
        return int(cur.rowcount)


def get_dashboard_stats(db_path: Path = DB_PATH) -> Dict[str, Any]:
    """Compute aggregate metrics from SQLite history for the Home Dashboard."""
    init_db(db_path)
    with _connect(db_path) as conn:
        total = conn.execute("SELECT COUNT(*) FROM analysis_history").fetchone()[0]
        avg_score = conn.execute("SELECT COALESCE(AVG(risk_score), 0) FROM analysis_history").fetchone()[0]
        risk_rows = conn.execute(
            "SELECT risk_level, COUNT(*) AS cnt FROM analysis_history GROUP BY risk_level"
        ).fetchall()
        cat_rows = conn.execute(
            "SELECT category_display, COUNT(*) AS cnt FROM analysis_history GROUP BY category_display"
        ).fetchall()

    return {
        "total_scans": int(total),
        "avg_risk_score": round(float(avg_score), 1),
        "risk_counts": {r["risk_level"]: int(r["cnt"]) for r in risk_rows},
        "category_counts": {r["category_display"]: int(r["cnt"]) for r in cat_rows},
    }
