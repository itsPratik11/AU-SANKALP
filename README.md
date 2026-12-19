# AU Sankalp — Multilingual Voice & Chat Banking Agent

AU Sankalp is a real-time, voice-first banking assistant for **AU Small Finance Bank** supporting **English, Hindi, Hinglish, Gujarati (`gu-IN`), and Marathi (`mr-IN`)** with deterministic security guardrails, Hybrid RAG over official product/rate documents, encrypted persistence, and warm human-agent handoff.

## Features
- **Hands-Free Voice Call UX:** One-click **Start Call** unlocks browser `AudioContext`, opens a `ws://localhost:8000/ws/call` WebSocket with `15s` heartbeat & `session_id` reconnect resume, runs adaptive ambient-noise VAD with `200ms`-guarded barge-in, and handles two-stage inactivity check-ins (`18s` prompt, `10s` closing hangup).
- **Deterministic 3-Step Security Guardrail (`SessionGuard`):** Enforces `UNVERIFIED → ASK_MOBILE → ASK_CIF → ASK_OTP → AUTHENTICATED` (with automatic OTP fallback when CIF is forgotten, `SECONDARY_AUTH` DOB/Email fallback after 3 failed OTPs or unavailable OTP, salted SHA-256 OTP hashing with `180s` TTL, and zero-leak PII redaction).
- **Hybrid RAG over Official KB:** Parses all 4 official `.docx` and `.pdf` Knowledge Base files into `data/kb_clean/` and retrieves top-4 chunks in `~4–5 ms` via `BM25Okapi` + TF-IDF cosine similarity + Reciprocal Rank Fusion (`rank_bm25`).
- **Encrypted Persistence & Reporting:** Encrypts transcripts, audio recording paths, and audit logs at rest (`sqlcipher3` AES-256 or `Fernet` field-level encryption via `DB_ENCRYPTION_KEY`), tracks per-turn latency (`turn_metrics`), and exposes `/api/reports/summary` and `/api/audit/{session_id}/export`.

## Local Setup

### 1. Environment Variables
Copy `backend/.env.example` to `backend/.env` and set your keys:
```powershell
Copy-Item backend\.env.example backend\.env
```
Required variables in `backend/.env`:
- `GROQ_API_KEY` — Groq API key (`openai/gpt-oss-120b` tool-calling LLM)
- `SARVAM_API_KEY` — Sarvam AI API subscription key (`saaras:v4` STT + `bulbul:v3` TTS)
- `DB_ENCRYPTION_KEY` — Fernet / SQLCipher encryption key for at-rest data

### 2. Sync Knowledge Base & Seed Mock Core Banking DB
```powershell
backend\venv\Scripts\python.exe -m backend.kb_sync
backend\venv\Scripts\python.exe -m backend.db_loader
```

### 3. Run Backend & Frontend
- **Backend (FastAPI on port `8000`):**
```powershell
backend\venv\Scripts\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8000 --reload --reload-include "*.py" --reload-exclude "*.db*" --reload-exclude "*.wav" --reload-exclude "*.webm" --reload-exclude "*.json"
```
- **Frontend (Vite + React on port `5173`):**
```powershell
npm --prefix frontend run dev
```
Open **http://localhost:5173/** in Chrome or Edge.

## Trial Customer Credentials
| Field | Value |
| --- | --- |
| Customer Name | `Pratik Kumawat` |
| Mobile Number | `9876543210` |
| CIF ID | `CIF9999` |
| Trial OTP | `123456` |
| DOB / Email (Secondary Auth) | `1996-05-14` / `pratik.kumawat@example.com` |
| Accounts | AU Royale Savings (`****4521`, ₹1,48,500), AU Salary (`****4512`, ₹62,000) |
| Cards & FD | Debit `****9999` (`ECOM: DISABLED`), Credit `****6712`, FD ₹2,50,000 @ `7.25%` |

## Running the Benchmark Suite
```powershell
backend\venv\Scripts\python.exe -m backend.benchmark
```
This parses all single-turn (`Categories 1–8`) and multi-turn (`A–H`) scenarios from `data/raw/Test Cases.docx` plus 6 Gujarati/Marathi cases into `tests/scenarios.json` and writes the full report to `data/benchmark_report.json`.
