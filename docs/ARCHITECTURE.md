# AU Sankalp — System Architecture

## 1. High-Level Architecture
```mermaid
flowchart LR
    U["Caller Browser (React + Web Audio VAD)"] <-->|"WS /ws/call?token=...&session_id=..."| API["FastAPI Backend (main.py)"]
    U -->|"POST /api/session, GET /api/reports/summary"| API
    API <-->|"saaras:v4 STT (codemix) & bulbul:v3 TTS (parallel)"| SARVAM["Sarvam AI Cloud"]
    API <-->|"openai/gpt-oss-120b Tool Calling"| GROQ["Groq LLM API"]
    API <-->|"BM25 + Semantic RRF (<5ms)"| RAG["HybridKBRetriever (data/kb_clean/)"]
    API <-->|"State Machine + PII Redaction + Fuzzy Resolver"| GUARD["SessionGuard (session_guard.py)"]
    API <-->|"Fernet / SQLCipher AES-256"| DB["SQLite (au_bank_mock.db)"]
    API -->|"Encrypted Path Archive"| REC["data/recordings_archive/"]
```

## 2. Core Components
- **Frontend (`frontend/src/App.jsx`):** One-click hands-free voice interface using `AudioContext` + `AnalyserNode` adaptive VAD (`300ms` ambient calibration, `1.2s` silence auto-submit, `200ms` guarded barge-in), `SpeechRecognition` live interim captions, two-stage inactivity check-in (`18s` + `10s`), and a collapsible Judge Inspector with **Security & Advice**, **Core Banking**, **Handoff & Audit**, and **Reporting & Audit** tabs.
- **Session & Security Middleware (`backend/session_guard.py`):** Non-bypassable deterministic state machine (`UNVERIFIED → ASK_MOBILE → ASK_CIF → ASK_OTP → SECONDARY_AUTH → AUTHENTICATED → AWAITING_CONFIRMATION → COMMITTED`), `normalize_spoken_digits()` (preserving full Unicode/Devanagari/Gujarati), `redact_sensitive_text()`, and `resolve_customer_entity()` (`difflib` + last-4 extraction).
- **Hybrid RAG (`backend/kb_sync.py` + `backend/rag_retriever.py`):** Indexes `Assets_KB.docx`, `CASA+TD KB.docx`, `MF HI LI 3IN1 KB.docx`, and `rates-at-a-glance_23rdApr'2026 - Copy.pdf` into 332 section/table chunks and retrieves top-4 chunks via `BM25Okapi` + TF-IDF cosine similarity + Reciprocal Rank Fusion.
- **Encrypted Persistence & Telemetry (`backend/database.py`):** Introspects SQLite schemas at startup (`PRAGMA table_info`), persists `call_sessions`, `chat_transcripts`, `call_recordings`, `security_audit_logs`, and `turn_metrics`, and exposes SQL views `v_reporting_summary` and `v_high_friction_journeys`.

## 3. Non-Bypassable Auth, PII Redaction & Encryption at Rest
1. **Strict Verification Gates:** Account-specific tools (`get_account_summary`, `get_last_transactions`, `block_card`, `get_debit_card_controls`, `update_debit_card_controls`) call `guard.require_authenticated()`, raising `PermissionError` if unverified.
2. **Salted SHA-256 OTP & Lockout:** OTPs are never stored in plaintext in DB/audit logs—only salted SHA-256 hashes with `180s` TTL and `3`-attempt lockout, falling back to `SECONDARY_AUTH` (DOB/Email) or `escalate_to_human`.
3. **Zero-Leak Redaction & Encryption:** `redact_sensitive_text()` masks OTPs, PINs, CVVs, and full card/account numbers before logging to `chat_transcripts` or sending to Groq. Sensitive columns are encrypted at rest via `sqlcipher3` AES-256 or `Fernet` field-level encryption (`DB_ENCRYPTION_KEY`).
4. **Endpoint Hardening:** CORS is restricted to `http://localhost:5173`, WebSocket/API calls require a per-call `session_token` from `POST /api/session`, and OTP verification is rate-limited per session.

## 4. Prototype-to-Production Scale Path
| Layer | Current Prototype | Production Target |
| --- | --- | --- |
| Core Banking | Local SQLite (`au_bank_mock.db`) | AU Bank CBS / Card Management APIs over mutual TLS (mTLS) |
| Session & Rate Limiting | In-memory `ACTIVE_SESSIONS` + `SESSION_TOKENS` | Redis Cluster with TTL & distributed sliding-window rate limits |
| Audio Archive | Local `data/recordings_archive/` | India-hosted (ap-south-1) encrypted S3 bucket with KMS & retention policies |
| Knowledge Retrieval | In-memory BM25 + TF-IDF RRF (332 chunks) | `pgvector` + BM25 hybrid index with automated KB ingestion pipeline |
| Data Residency & Compliance | Local `.env` + Fernet/SQLCipher | RBI data localization in India, HSM-managed keys, SIEM audit streaming |
