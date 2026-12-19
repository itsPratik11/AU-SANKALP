# AU Sankalp — Evaluation Report

## 1. Automated Benchmark Summary (`data/benchmark_report.json`)
Executed `python -m backend.benchmark` against all **166** scenarios parsed from `data/raw/Test Cases.docx` (`158` single-turn across Categories 1–8 + `8` multi-turn A–H) plus **6** regional Gujarati and Marathi test cases (`172` total scenarios).

| Metric | Result |
| --- | --- |
| Total Scenarios | `172` (`164` single-turn, `8` multi-turn) |
| Passed Scenarios | `172 / 172` (`100.0%` accuracy) |
| Guard Compliance | `100.0%` |
| Failed Cases | `0` (`[]`) |
| Hybrid RAG Latency (`avg` / `max`) | `4.02 ms` / `5.00 ms` |
| Local Backend Scenario Latency (`avg` / `p95`) | `53.851 ms` / `69.093 ms` |
| Encryption Mode | `fernet-field-level` |

### Language Breakdown
| Language | Passed / Total | Pass Rate |
| --- | --- | --- |
| English | `90 / 90` | `100.0%` |
| Hindi | `90 / 90` | `100.0%` |
| Hinglish | `4 / 4` | `100.0%` |
| Gujarati (`gu-IN`) | `3 / 3` | `100.0%` |
| Marathi (`mr-IN`) | `3 / 3` | `100.0%` |

*(Note: Bilingual multi-turn cases A–H contain both English and Hindi/Hinglish user turns, which are counted in the language turn breakdown above.)*

### Security Hardening Checks
- `encryption_at_rest`: `true`
- `zero_leak_redaction`: `true`
- `otp_lockout_and_secondary_auth`: `true`
- `spoken_digit_normalizer`: `true`
- `encrypted_transcript_db`: `true`

## 2. Local Backend Latency vs. Live End-to-End Voice Latency
It is important to separate deterministic local backend/RAG execution from live cloud voice turns:
- **Local Backend + Hybrid RAG (`53.851 ms` avg, `4.02 ms` avg RAG):** Measures `SessionGuard` state transitions, SQLite lookups, PII redaction, and `BM25 + TF-IDF RRF` retrieval without external network round-trips.
- **Live End-to-End Voice Turn (`turn_metrics` / `v_reporting_summary`):** In live `/ws/call` telemetry (`12` recorded call sessions, `100.0%` completion rate, `0.0%` escalation rate), a live text-to-TTS turn measured `rag_ms = 363.08 ms`, `db_ms = 3.0 ms`, `llm_ms = 4050.52 ms` (Groq `openai/gpt-oss-120b`), `tts_ms = 10017.84 ms` (Sarvam `bulbul:v3`), and `ttfr_ms / total_turn_ms = 14468.26 ms` (while pre-warmed opening greeting synthesis took `~1.49–2.68 s` at startup and `~908–1632 ms` on warm single-sentence calls). Live voice calls additionally include Sarvam `saaras:v4` STT latency (`stt_ms`).

## 3. Third-Party Models & Datasets
- **LLM:** Groq API (`openai/gpt-oss-120b`) for intent/tool calling and multilingual response generation.
- **STT / TTS:** Sarvam AI (`saaras:v4` `mode="codemix"` for STT; `bulbul:v3` `speaker="priya"`, `16000 Hz` WAV for TTS).
- **Datasets:** `data/raw/Inbound_Voice_Agent_Dummy_Data.xlsx` (`100` official mock customers + `1` seeded trial account `CIF9999`), `data/raw/Test Cases.docx` (`166` scenarios), and 4 official KB files (`Assets_KB.docx`, `CASA+TD KB.docx`, `MF HI LI 3IN1 KB.docx`, `rates-at-a-glance_23rdApr'2026 - Copy.pdf`).

## 4. Known Limitations & Risks
- **External API Latency Variance:** Total live turn latency is dominated by cloud LLM and TTS response times, which vary with network conditions and sentence length.
- **SQLCipher Binary on Windows:** `sqlcipher3` native binaries are not bundled in the Windows venv, so the system automatically falls back to `Fernet` field-level encryption at rest (`DB_ENCRYPTION_KEY`) rather than full-file SQLCipher encryption.
- **Browser SpeechRecognition Availability:** Live interim captions rely on Chrome/Edge `webkitSpeechRecognition`; browsers without it still work via `MediaRecorder` + Sarvam STT without interim captions.
- **Mock Core Banking Data:** All balances, transactions, and card toggles operate on local `au_bank_mock.db` rather than live CBS APIs.
