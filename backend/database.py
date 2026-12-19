"""Encrypted SQLite persistence for call sessions, chat transcripts, audio recordings, and security audits."""

from __future__ import annotations

import base64
import hashlib
import math
import os
import sqlite3
from pathlib import Path
from typing import Any

from cryptography.fernet import Fernet, InvalidToken
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
DB_PATH = Path(__file__).resolve().parent / "au_bank_mock.db"
RECORDINGS_DIR = BASE_DIR / "data" / "recordings_archive"

load_dotenv(Path(__file__).resolve().parent / ".env")

try:
    import sqlcipher3  # type: ignore

    HAS_SQLCIPHER = True
except ImportError:
    sqlcipher3 = None
    HAS_SQLCIPHER = False


def _get_fernet() -> Fernet:
    """Derive or load a valid Fernet key from DB_ENCRYPTION_KEY."""
    raw_key = os.getenv("DB_ENCRYPTION_KEY", "").strip()
    if raw_key:
        try:
            return Fernet(raw_key.encode("utf-8"))
        except Exception:
            digest = hashlib.sha256(raw_key.encode("utf-8")).digest()
            return Fernet(base64.urlsafe_b64encode(digest))
    # Fallback deterministic dev key only if env is missing
    digest = hashlib.sha256(b"au-sankalp-local-dev-key").digest()
    return Fernet(base64.urlsafe_b64encode(digest))


def encryption_mode() -> str:
    """Return active encryption-at-rest mode."""
    return "sqlcipher3-aes256+fernet" if HAS_SQLCIPHER else "fernet-field-level"


def encrypt_field(value: str | None) -> str | None:
    """Encrypt a sensitive string field using Fernet."""
    if value is None:
        return None
    if value.startswith("enc:"):
        return value
    token = _get_fernet().encrypt(value.encode("utf-8")).decode("utf-8")
    return f"enc:{token}"


def decrypt_field(value: str | None) -> str | None:
    """Decrypt a Fernet-encrypted field (idempotent for plaintext)."""
    if value is None:
        return None
    if not value.startswith("enc:"):
        return value
    try:
        return _get_fernet().decrypt(value[4:].encode("utf-8")).decode("utf-8")
    except InvalidToken:
        return "[DECRYPTION_FAILED]"


def get_db_connection(db_path: Path = DB_PATH) -> sqlite3.Connection:
    """Open SQLite (or SQLCipher AES-256 if available) connection with Row factory."""
    if HAS_SQLCIPHER and sqlcipher3 is not None:
        conn = sqlcipher3.connect(str(db_path))
        key = os.getenv("DB_ENCRYPTION_KEY", "au-sankalp-local-dev-key").replace("'", "")
        conn.execute(f"PRAGMA key = '{key}'")
    else:
        conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    return conn


def _sanitize_value(val: Any) -> Any:
    """Convert NaN floats to None so JSON/dict consumers never crash."""
    if isinstance(val, float) and math.isnan(val):
        return None
    return val


TABLE_SCHEMAS: dict[str, list[str]] = {}


def introspect_schemas(db_path: Path = DB_PATH) -> dict[str, list[str]]:
    """Introspect actual SQLite table schemas via PRAGMA table_info at startup."""
    global TABLE_SCHEMAS
    if not db_path.exists():
        return TABLE_SCHEMAS
    schemas: dict[str, list[str]] = {}
    with get_db_connection(db_path) as conn:
        tables = [
            r[0]
            for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
            ).fetchall()
        ]
        for tbl in tables:
            cols = [r[1] for r in conn.execute(f'PRAGMA table_info("{tbl}")').fetchall()]
            schemas[tbl] = cols
    TABLE_SCHEMAS = schemas
    return schemas


def normalize_row(
    row: sqlite3.Row | dict[str, Any] | None,
    table_name: str = "customer_master",
    db_path: Path = DB_PATH,
) -> dict[str, Any] | None:
    """Normalize a SQLite row dict with safe None defaults for any missing/NaN columns."""
    if row is None:
        return None
    raw = {k: _sanitize_value(v) for k, v in dict(row).items()}
    if table_name not in TABLE_SCHEMAS:
        introspect_schemas(db_path)
    cols = TABLE_SCHEMAS.get(table_name, [])
    normalized: dict[str, Any] = {col: raw.get(col, None) for col in cols}
    for k, v in raw.items():
        if k not in normalized:
            normalized[k] = v
    return normalized


def safe_fetch_customer(cif_id: str, db_path: Path = DB_PATH) -> dict[str, Any] | None:
    """Fetch and schema-normalize a customer_master row by CIF ID."""
    if not cif_id or not db_path.exists():
        return None
    with get_db_connection(db_path) as conn:
        row = conn.execute(
            'SELECT * FROM customer_master WHERE "CIF ID" = ?',
            (cif_id,),
        ).fetchone()
    return normalize_row(row, "customer_master", db_path)


def safe_fetch_transactions(
    account_no: str,
    limit: int = 5,
    db_path: Path = DB_PATH,
) -> list[dict[str, Any]]:
    """Fetch and schema-normalize recent transactions for an account number."""
    if not account_no or not db_path.exists():
        return []
    with get_db_connection(db_path) as conn:
        rows = conn.execute(
            'SELECT "Txn Date", "Txn Description", "Txn Type", "Amount" FROM last_5_transactions WHERE "Account No" = ? LIMIT ?',
            (account_no, limit),
        ).fetchall()
    return [
        norm
        for r in rows
        if (norm := normalize_row(r, "last_5_transactions", db_path)) is not None
    ]


def ensure_runtime_tables(conn: sqlite3.Connection) -> None:
    """Create call_sessions, chat_transcripts, call_recordings, security_audit_logs, and interaction_audit_logs."""
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS call_sessions (
            session_id TEXT PRIMARY KEY,
            session_token_hash TEXT,
            cif_id TEXT,
            guard_state TEXT NOT NULL,
            language TEXT,
            started_at TEXT NOT NULL DEFAULT (datetime('now')),
            ended_at TEXT
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS chat_transcripts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id TEXT NOT NULL,
            role TEXT NOT NULL,
            text_encrypted TEXT NOT NULL,
            redacted_preview TEXT NOT NULL,
            language TEXT,
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS call_recordings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id TEXT NOT NULL,
            turn_index INTEGER NOT NULL,
            mime_type TEXT NOT NULL,
            file_path_encrypted TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS security_audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL DEFAULT (datetime('now')),
            session_id TEXT NOT NULL,
            cif_id TEXT,
            state TEXT NOT NULL,
            action TEXT NOT NULL,
            details_encrypted TEXT
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS interaction_audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL DEFAULT (datetime('now')),
            session_id TEXT NOT NULL,
            cif_id TEXT,
            state TEXT NOT NULL,
            action TEXT NOT NULL,
            details TEXT
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS turn_metrics (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id TEXT NOT NULL,
            turn_number INTEGER NOT NULL,
            language TEXT,
            intent TEXT,
            auth_state TEXT,
            stt_ms REAL DEFAULT 0,
            rag_ms REAL DEFAULT 0,
            llm_ms REAL DEFAULT 0,
            db_ms REAL DEFAULT 0,
            tts_ms REAL DEFAULT 0,
            ttfr_ms REAL DEFAULT 0,
            total_turn_ms REAL DEFAULT 0,
            outcome TEXT NOT NULL DEFAULT 'resolved',
            unresolved_flag INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        )
        """
    )
    conn.execute(
        """
        CREATE VIEW IF NOT EXISTS v_reporting_summary AS
        SELECT
            (SELECT COUNT(*) FROM call_sessions) AS total_calls,
            COUNT(*) AS total_turns,
            ROUND(100.0 * SUM(CASE WHEN outcome = 'resolved' THEN 1 ELSE 0 END) / MAX(1, COUNT(*)), 2) AS completion_rate_pct,
            ROUND(100.0 * COUNT(DISTINCT CASE WHEN outcome = 'escalated' THEN session_id END) / MAX(1, (SELECT COUNT(*) FROM call_sessions)), 2) AS escalation_rate_pct,
            ROUND(COALESCE(AVG(ttfr_ms), 0), 2) AS avg_ttfr_ms,
            ROUND(COALESCE(AVG(total_turn_ms), 0), 2) AS avg_total_turn_ms
        FROM turn_metrics
        """
    )
    conn.execute(
        """
        CREATE VIEW IF NOT EXISTS v_high_friction_journeys AS
        SELECT
            session_id,
            COUNT(*) AS friction_turns,
            GROUP_CONCAT(DISTINCT outcome) AS outcomes,
            GROUP_CONCAT(DISTINCT intent) AS intents,
            MAX(unresolved_flag) AS has_unresolved,
            ROUND(COALESCE(AVG(total_turn_ms), 0), 2) AS avg_turn_ms,
            MAX(created_at) AS last_event_at
        FROM turn_metrics
        WHERE unresolved_flag = 1
           OR outcome IN ('auth_friction', 'escalated', 'error', 'clarification_needed')
        GROUP BY session_id
        ORDER BY friction_turns DESC, last_event_at DESC
        """
    )
    conn.commit()


def upsert_call_session(
    session_id: str,
    guard_state: str,
    cif_id: str | None = None,
    session_token_hash: str | None = None,
    language: str | None = None,
    ended: bool = False,
    db_path: Path = DB_PATH,
) -> None:
    """Create or update a call session record."""
    if not db_path.exists():
        return
    with get_db_connection(db_path) as conn:
        ensure_runtime_tables(conn)
        existing = conn.execute(
            "SELECT session_id FROM call_sessions WHERE session_id = ?",
            (session_id,),
        ).fetchone()
        if existing:
            conn.execute(
                """
                UPDATE call_sessions
                SET cif_id = COALESCE(?, cif_id),
                    guard_state = ?,
                    language = COALESCE(?, language),
                    ended_at = CASE WHEN ? THEN datetime('now') ELSE ended_at END
                WHERE session_id = ?
                """,
                (cif_id, guard_state, language, 1 if ended else 0, session_id),
            )
        else:
            conn.execute(
                """
                INSERT INTO call_sessions (session_id, session_token_hash, cif_id, guard_state, language)
                VALUES (?, ?, ?, ?, ?)
                """,
                (session_id, session_token_hash, cif_id, guard_state, language),
            )
        conn.commit()


def log_chat_transcript(
    session_id: str,
    role: str,
    redacted_text: str,
    language: str | None = None,
    db_path: Path = DB_PATH,
) -> None:
    """Persist a redacted chat message with Fernet encryption at rest."""
    if not db_path.exists():
        return
    enc_text = encrypt_field(redacted_text) or ""
    with get_db_connection(db_path) as conn:
        ensure_runtime_tables(conn)
        conn.execute(
            """
            INSERT INTO chat_transcripts (session_id, role, text_encrypted, redacted_preview, language)
            VALUES (?, ?, ?, ?, ?)
            """,
            (session_id, role, enc_text, redacted_text[:160], language),
        )
        conn.commit()


def save_call_recording(
    session_id: str,
    turn_index: int,
    audio_bytes: bytes,
    mime_type: str = "audio/webm",
    db_path: Path = DB_PATH,
) -> Path | None:
    """Save caller audio bytes to data/recordings_archive/<session_id>/ and log encrypted path."""
    if not audio_bytes:
        return None
    ext = "wav" if "wav" in (mime_type or "").lower() else "webm"
    session_dir = RECORDINGS_DIR / session_id
    session_dir.mkdir(parents=True, exist_ok=True)
    file_path = session_dir / f"turn_{turn_index:03d}.{ext}"
    file_path.write_bytes(audio_bytes)

    if db_path.exists():
        rel_path = str(file_path.relative_to(BASE_DIR))
        enc_path = encrypt_field(rel_path) or ""
        with get_db_connection(db_path) as conn:
            ensure_runtime_tables(conn)
            conn.execute(
                """
                INSERT INTO call_recordings (session_id, turn_index, mime_type, file_path_encrypted)
                VALUES (?, ?, ?, ?)
                """,
                (session_id, turn_index, mime_type, enc_path),
            )
            conn.commit()
    return file_path


def log_security_audit(
    session_id: str,
    cif_id: str | None,
    state: str,
    action: str,
    details: str = "",
    db_path: Path = DB_PATH,
) -> None:
    """Write security event to encrypted security_audit_logs and UI-visible interaction_audit_logs."""
    if not db_path.exists():
        return
    enc_details = encrypt_field(details) or ""
    with get_db_connection(db_path) as conn:
        ensure_runtime_tables(conn)
        conn.execute(
            """
            INSERT INTO security_audit_logs (session_id, cif_id, state, action, details_encrypted)
            VALUES (?, ?, ?, ?, ?)
            """,
            (session_id, cif_id, state, action, enc_details),
        )
        conn.execute(
            """
            INSERT INTO interaction_audit_logs (session_id, cif_id, state, action, details)
            VALUES (?, ?, ?, ?, ?)
            """,
            (session_id, cif_id, state, action, details),
        )
        conn.commit()


def log_turn_metric(
    session_id: str,
    turn_number: int,
    language: str,
    intent: str,
    auth_state: str,
    stt_ms: float,
    rag_ms: float,
    llm_ms: float,
    db_ms: float,
    tts_ms: float,
    ttfr_ms: float,
    total_turn_ms: float,
    outcome: str = "resolved",
    unresolved_flag: int = 0,
    db_path: Path = DB_PATH,
) -> None:
    """Persist per-turn latency telemetry and outcome to turn_metrics."""
    if not db_path.exists():
        return
    with get_db_connection(db_path) as conn:
        ensure_runtime_tables(conn)
        conn.execute(
            """
            INSERT INTO turn_metrics (
                session_id, turn_number, language, intent, auth_state,
                stt_ms, rag_ms, llm_ms, db_ms, tts_ms, ttfr_ms, total_turn_ms,
                outcome, unresolved_flag
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                session_id,
                turn_number,
                language,
                intent,
                auth_state,
                round(stt_ms, 2),
                round(rag_ms, 2),
                round(llm_ms, 2),
                round(db_ms, 2),
                round(tts_ms, 2),
                round(ttfr_ms, 2),
                round(total_turn_ms, 2),
                outcome,
                unresolved_flag,
            ),
        )
        conn.commit()


def get_reporting_summary(db_path: Path = DB_PATH) -> dict[str, Any]:
    """Query v_reporting_summary, v_high_friction_journeys, language/intent breakdowns, and recent KPIs."""
    if not db_path.exists():
        return {"summary": {}, "language_distribution": [], "top_intents": [], "high_friction_journeys": [], "recent_calls": []}
    with get_db_connection(db_path) as conn:
        ensure_runtime_tables(conn)
        summary_row = conn.execute("SELECT * FROM v_reporting_summary").fetchone()
        friction_rows = conn.execute("SELECT * FROM v_high_friction_journeys LIMIT 20").fetchall()
        lang_rows = conn.execute(
            "SELECT COALESCE(language, 'Unknown') AS language, COUNT(*) AS turns FROM turn_metrics GROUP BY language ORDER BY turns DESC"
        ).fetchall()
        intent_rows = conn.execute(
            "SELECT COALESCE(intent, 'general') AS intent, COUNT(*) AS turns FROM turn_metrics GROUP BY intent ORDER BY turns DESC LIMIT 10"
        ).fetchall()
        recent_calls = conn.execute(
            "SELECT session_id, cif_id, guard_state, language, started_at, ended_at FROM call_sessions ORDER BY started_at DESC LIMIT 15"
        ).fetchall()
    return {
        "summary": dict(summary_row) if summary_row else {},
        "language_distribution": [dict(r) for r in lang_rows],
        "top_intents": [dict(r) for r in intent_rows],
        "high_friction_journeys": [dict(r) for r in friction_rows],
        "recent_calls": [dict(r) for r in recent_calls],
    }


def export_session_audit(session_id: str, db_path: Path = DB_PATH) -> dict[str, Any]:
    """Assemble full traceable audit trail (session, decrypted redacted transcripts, metrics, security logs)."""
    if not db_path.exists():
        return {"session_id": session_id, "error": "Database unavailable"}
    with get_db_connection(db_path) as conn:
        ensure_runtime_tables(conn)
        sess = conn.execute(
            "SELECT session_id, cif_id, guard_state, language, started_at, ended_at FROM call_sessions WHERE session_id = ?",
            (session_id,),
        ).fetchone()
        tx_rows = conn.execute(
            "SELECT id, role, text_encrypted, redacted_preview, language, created_at FROM chat_transcripts WHERE session_id = ? ORDER BY id ASC",
            (session_id,),
        ).fetchall()
        tm_rows = conn.execute(
            "SELECT * FROM turn_metrics WHERE session_id = ? ORDER BY turn_number ASC, id ASC",
            (session_id,),
        ).fetchall()
        sec_rows = conn.execute(
            "SELECT id, timestamp, cif_id, state, action, details_encrypted FROM security_audit_logs WHERE session_id = ? ORDER BY id ASC",
            (session_id,),
        ).fetchall()
        rec_rows = conn.execute(
            "SELECT id, turn_index, mime_type, file_path_encrypted, created_at FROM call_recordings WHERE session_id = ? ORDER BY turn_index ASC",
            (session_id,),
        ).fetchall()

    transcripts = [
        {
            "id": r["id"],
            "role": r["role"],
            "text": decrypt_field(r["text_encrypted"]) or r["redacted_preview"],
            "language": r["language"],
            "created_at": r["created_at"],
        }
        for r in tx_rows
    ]
    security_logs = [
        {
            "id": r["id"],
            "timestamp": r["timestamp"],
            "cif_id": r["cif_id"],
            "state": r["state"],
            "action": r["action"],
            "details": decrypt_field(r["details_encrypted"]) or "",
        }
        for r in sec_rows
    ]
    recordings = [
        {
            "id": r["id"],
            "turn_index": r["turn_index"],
            "mime_type": r["mime_type"],
            "file_path": decrypt_field(r["file_path_encrypted"]) or "",
            "created_at": r["created_at"],
        }
        for r in rec_rows
    ]
    return {
        "session_id": session_id,
        "session": dict(sess) if sess else None,
        "chat_transcripts": transcripts,
        "turn_metrics": [dict(r) for r in tm_rows],
        "security_audit_logs": security_logs,
        "call_recordings": recordings,
    }
