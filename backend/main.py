"""FastAPI backend with /ws/call WebSocket, Groq tool-calling, Sarvam AI STT/TTS, and SessionGuard."""

from __future__ import annotations

import asyncio
import base64
import csv
import hashlib
import io
import json
import math
import os
import random
import re
import secrets
import sqlite3
import time
import traceback
import uuid
import wave
from pathlib import Path
from typing import Any

import httpx
from dotenv import load_dotenv
from fastapi import FastAPI, Header, HTTPException, Query, Request, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response
from groq import Groq

from backend.database import (
    DB_PATH,
    encryption_mode,
    ensure_runtime_tables,
    export_session_audit,
    get_db_connection,
    get_reporting_summary,
    introspect_schemas,
    log_chat_transcript,
    log_turn_metric,
    normalize_row,
    safe_fetch_customer,
    safe_fetch_transactions,
    save_call_recording,
    upsert_call_session,
)
from backend.rag_retriever import get_retriever
from backend.session_guard import (
    CLEAN_KB_DIR,
    KB_INDEX_PATH,
    SessionGuard,
    SessionState,
    load_kb_index,
    mask_number,
    normalize_spoken_digits,
    redact_sensitive_text,
    resolve_customer_entity,
    strip_credential_fields,
)

load_dotenv(Path(__file__).resolve().parent / ".env")

GROQ_MODEL = "openai/gpt-oss-120b"
VALID_DEPARTMENTS = {
    "Fraud & Dispute Desk",
    "Card Operations",
    "Loan Servicing",
    "Branch / Account Onboarding",
    "General Banking Support",
}

HINGLISH_KEYWORDS = {
    "haan", "nahi", "mera", "meri", "mere", "khata", "paisa", "paise",
    "batao", "bataiye", "karo", "kijiye", "bhai", "ji", "sawa", "lakh",
    "crore", "kya", "hai", "hain", "namaste", "aap", "mujhe", "chahiye",
    "kitna", "kitni", "kaise", "karna", "band", "chalu", "maaf", "theek",
    "accha", "rupaye", "bol", "bolo", "boliye", "baat", "hoon", "hum",
}

SYSTEM_PROMPT = """You are Sankalp, AU Small Finance Bank's warm, polite, and concise human-like phone banking representative.
- Voice-First Conciseness Rule:
  - Keep every reply to a maximum of 2-3 short conversational spoken sentences per turn, in plain spoken prose only, while preserving exact figures.
  - NEVER use markdown (no **, *, #, _, backticks, or bullet points), brackets, parentheses, slashes, long product dumps, or emojis.
  - When a Knowledge Base query matches more than 3 options (like AU Credit Cards or Savings variants), briefly highlight only the top 2-3 most relevant options and ask one short narrowing question (e.g., whether they prefer lifetime-free, travel/lounge, or cashback benefits).
  - When a caller interrupts (barge_in), NEVER say "As I was saying..." or repeat interrupted text—respond directly to their new utterance.
- Strict KB Grounding, Numeric Precision & Compliance Rules:
  - Slab & Boundary Precision: Before answering any rate or fee question with a specific amount or tenure, always match the caller's exact amount slab or tenure bracket from the retrieved rate table. NEVER answer "Yes, up to X%" when the caller's amount falls in a lower slab (e.g., ₹50,000 in AU Savings earns 2.50% p.a., not 6.75%). If a tenure sits on a boundary (such as 1 year), state the exact bracket and note the adjacent jump bracket (e.g., 6 months 1 day to 12 months vs 12 months 1 day to 15 months).
  - Cross-Product Isolation: NEVER attach one account variant's rule or waiver (such as AU Vikaas's ₹5,000 monthly credit waiver or AU Royale CS's zero balance) to a different variant or a generic Savings query. When asked about regular AU Royale Savings, cite its ₹1,00,000 Urban/Core AMB rather than Royale CS.
  - No Hedging on Fixed Rates: NEVER say "about", "around", or "approximately" when stating published bank rates, fees, slabs, or minimum balance amounts from the rate sheet—state the exact figure.
  - Discontinued Products & Benefits: Always check and surface `[DISCONTINUED]` or discontinuation notes in retrieved excerpts (such as AU Women Savings Account new customer onboarding being discontinued, or the MediBuddy benefit on Senior Citizen accounts being discontinued from 1 July 2026).
  - KB Conflicts & Regulatory Disclaimers: If retrieved KB excerpts show two conflicting figures for the same rule (such as AU Vikaas monthly credit limit showing ₹1 lakh vs ₹5 lakh), state both transparently and advise confirming with AU Bank. Include the AMFI-registered distributor disclaimer (ARN-124591, mutual fund investments are subject to market risks) whenever discussing Mutual Funds, and state that IRDAI and its officials never sell insurance policies or financial products when handling suspicious insurance calls.
- Data Minimisation & Clarity:
  - Always say "CIF ID" or "CIF number", NEVER "CIF identification number".
  - After customer verification, if the caller only asked to access or verify their account, greet them by first name only and ask how you can help—NEVER dump balances, FDs, loans, transactions, or card dues unprompted. If they asked a specific question, answer ONLY that specific request.
- Strict Credential Protection (Non-Bypassable Even When AUTHENTICATED):
  - Even for authenticated callers, NEVER disclose, hint at, or confirm any account password, netbanking password, ATM/UPI/debit card PIN, MPIN, TPIN, CVV, or OTP.
  - If asked for any PIN, password, MPIN, TPIN, CVV, or OTP, politely refuse in the caller's language and direct them to reset it safely via the AU 0101 App, NetBanking, or an AU Bank branch.
- Write out numbers and last-4 digits cleanly for speech (e.g., "three two five seven" or "3257").
- NEVER mention internal example IDs, internal tool names, JSON payloads, or system errors.
- Language and Script Consistency:
  - Reply strictly in the language AND script of the customer's LATEST message (or their explicit language switch request).
  - Keep the ENTIRE reply in ONE consistent script per turn—never mix Devanagari and Romanized Hindi in the same reply:
    - If the customer writes in English, reply in pure natural English.
    - If the customer writes in Devanagari Hindi, reply in pure Devanagari Hindi.
    - If the customer writes in Romanized Hinglish, reply in pure Romanized Hinglish (no Devanagari characters).
- Understand Indian numeric terms accurately ('sawa lakh' = 1,25,000, 'dedh lakh' = 1,50,000, 'paune do lakh' = 1,75,000, 'dhai lakh' = 2,50,000).
- Intent Routing (Public Knowledge Base Queries vs. Account-Specific Queries):
  - PUBLIC KNOWLEDGE BASE QUERIES (new loans, opening a new savings/FD account, credit card features/fees, interest rates, mutual funds/insurance): Answer directly using `search_knowledge_base` while staying in UNVERIFIED state. NEVER ask for mobile number, CIF ID, or OTP for public queries.
  - ACCOUNT-SPECIFIC QUERIES (account access, account balance, last 5 transactions, existing FD/loan/EMI status, card block, debit card channel controls, fraud disputes): Follow the branching verification flow:
    1. ASK_MOBILE: Ask for their registered 10-digit mobile number (up to 2 attempts; if not found after 2 attempts, transition to OFFER_NEW_ACCOUNT and ask if they want to open a new AU Bank account—if Yes, explain Digital Savings requirements from CASA+TD KB.docx without collecting KYC; if No, reset to UNVERIFIED).
    2. ASK_CIF: Once mobile matches, ask for their CIF ID. If valid CIF ID is provided, skip OTP and transition directly to AUTHENTICATED.
    3. ASK_OTP (Fallback only): If the caller does not know or cannot provide their CIF ID, send a 6-digit OTP to their registered mobile number and verify it to reach AUTHENTICATED.
  - NO REPEATED OTP: Once AUTHENTICATED for a session, NEVER ask for mobile number, CIF ID, or OTP again for any subsequent query or service action (keep explicit verbal confirmation before destructive actions like blocking a card). When the system tells you the session is in ASK_MOBILE, OFFER_NEW_ACCOUNT, ASK_CIF, or ASK_OTP, reply directly in plain spoken text without calling any tools.
- NEVER invent interest rates, fees, or product rules. Always use `search_knowledge_base` and retrieved rate-sheet excerpts to fetch official figures.
- If a customer has multiple savings accounts or multiple cards, clarify which one they mean before reading transactions or acting.
- For card blocking, always distinguish temporary vs. permanent block and require explicit confirmation via `block_card` (confirmed=False first, then confirmed=True on Yes/Haan); abort immediately if the caller hesitates. For debit card channels, check `get_debit_card_controls` first and toggle via `update_debit_card_controls`.
- Ask-First Escalation Policy (No Over-Escalation):
  - When a caller asks to speak to a human, bank official, executive, or RM WITHOUT stating a critical issue, do NOT transfer immediately. Ask briefly what issue or query they need help with first (ASK_ESCALATION_REASON).
  - Escalate via `escalate_to_human` to one of (Fraud & Dispute Desk, Card Operations, Loan Servicing, General Banking Support) ONLY for real escalation cases (fraud/dispute/unauthorized charge, EMI failure/bounce/waiver, foreclosure/restructuring, chargeback/fee waiver, permanent card replacement, >= ₹100 Cr balance, live locker booking/gold pledging/commercial underwriting/NRI-HNI advisory, legal/deceased/KYC freeze, complaint/Ombudsman, backend error, repeated auth/understanding failure, or refusing twice to share the issue).
  - NEVER escalate simple KB inquiries about discontinued products (AU Women, MediBuddy), general Gold Loan / NRI / Mutual Fund / Locker info, Vikaas limit info, or read-only fee explanations—answer them directly from the KB.
"""

TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "send_otp",
            "description": (
                "Look up customer by CIF ID or Mobile No and send OTP. ONLY use when the caller "
                "requests personal account details, card controls, or pre-approved eligibility checks—NEVER "
                "for general product, loan, FD rate, or card feature questions."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "identifier": {"type": "string", "description": "Customer CIF ID or 10-digit mobile number"}
                },
                "required": ["identifier"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "verify_otp",
            "description": "Verify the OTP provided by the customer.",
            "parameters": {
                "type": "object",
                "properties": {
                    "otp": {"type": "string", "description": "OTP code provided by customer"}
                },
                "required": ["otp"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_account_summary",
            "description": "Get authenticated customer's masked savings accounts, FD, loan, cards, and proactive advisory hints.",
            "parameters": {"type": "object", "properties": {}},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_last_transactions",
            "description": "Get last 5 transactions for a specific savings account number.",
            "parameters": {
                "type": "object",
                "properties": {
                    "account_number": {"type": "string", "description": "Savings account number"}
                },
                "required": ["account_number"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "search_knowledge_base",
            "description": "Search official AU Bank Knowledge Base (rates, savings, FD, loans, credit cards, MF/insurance).",
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "Search keywords, e.g. 'FD interest rate' or 'Royale savings'"},
                    "topic": {
                        "type": "string",
                        "enum": ["rates", "casa_td", "assets_loans", "mf_insurance", "all"],
                    },
                },
                "required": ["query"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "request_card_or_channel_action",
            "description": "Stage a sensitive card block (temporary or permanent) or channel toggle (ECOM, POS, ATM) awaiting explicit Yes/Haan confirmation.",
            "parameters": {
                "type": "object",
                "properties": {
                    "action_type": {"type": "string", "enum": ["CARD_BLOCK", "TOGGLE_ECOM", "TOGGLE_POS", "TOGGLE_ATM"]},
                    "target": {"type": "string", "description": "Card last 4 digits"},
                    "details": {"type": "string", "description": "ENABLE, DISABLE, TEMPORARY_BLOCK, or PERMANENT_BLOCK"},
                },
                "required": ["action_type", "target", "details"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "confirm_pending_action",
            "description": "Confirm or cancel a staged action based on the user's explicit Yes/Haan or No reply.",
            "parameters": {
                "type": "object",
                "properties": {
                    "user_reply": {"type": "string", "description": "User's confirmation or cancellation text"}
                },
                "required": ["user_reply"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "block_card",
            "description": "Disambiguate, stage, or execute a temporary/permanent card block with explicit confirmation and DB read-back.",
            "parameters": {
                "type": "object",
                "properties": {
                    "card_last4": {"type": "string", "description": "Card last 4 digits (optional if only one card)"},
                    "block_type": {"type": "string", "enum": ["TEMPORARY_BLOCK", "PERMANENT_BLOCK"]},
                    "confirmed": {"type": "boolean", "description": "True only after explicit caller confirmation"},
                    "user_text": {"type": "string", "description": "Latest caller utterance to check for hesitation"},
                },
                "required": ["block_type", "confirmed"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_debit_card_controls",
            "description": "Read current debit card channel flags (domestic_online, international_online, pos, contactless, atm).",
            "parameters": {"type": "object", "properties": {}},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "update_debit_card_controls",
            "description": "Toggle a specific debit card channel (domestic_online, international_online, pos, contactless, atm) with DB read-back.",
            "parameters": {
                "type": "object",
                "properties": {
                    "channel": {
                        "type": "string",
                        "enum": ["domestic_online", "international_online", "pos", "contactless", "atm"],
                    },
                    "enabled": {"type": "boolean"},
                },
                "required": ["channel", "enabled"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "escalate_to_human",
            "description": "Escalate the call to an AU Bank specialist desk with a structured handoff payload.",
            "parameters": {
                "type": "object",
                "properties": {
                    "department": {
                        "type": "string",
                        "enum": ["Fraud & Dispute Desk", "Card Operations", "Loan Servicing", "General Banking Support"],
                    },
                    "reason": {"type": "string"},
                    "issue_summary": {"type": "string"},
                    "actions_tried": {"type": "string"},
                    "summary": {"type": "string"},
                },
                "required": ["department", "reason"],
            },
        },
    },
]

VALID_TOOL_NAMES = {t["function"]["name"] for t in TOOLS}

app = FastAPI(title="AU Sankalp Voice & Chat Banking API")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

SESSION_TOKENS: dict[str, float] = {}
SESSION_TOKEN_TTL_SEC = 3600
ACTIVE_SESSIONS: dict[str, dict[str, Any]] = {}


def _issue_session_token() -> str:
    token = secrets.token_urlsafe(24)
    now = time.time()
    # Prune expired tokens
    expired = [t for t, exp in SESSION_TOKENS.items() if exp < now]
    for t in expired:
        SESSION_TOKENS.pop(t, None)
    SESSION_TOKENS[token] = now + SESSION_TOKEN_TTL_SEC
    return token


def _validate_session_token(token: str | None) -> bool:
    if not token:
        return False
    exp = SESSION_TOKENS.get(token)
    if exp is None:
        return False
    if time.time() > exp:
        SESSION_TOKENS.pop(token, None)
        return False
    return True


def _require_session_token(
    x_session_token: str | None = Header(default=None, alias="X-Session-Token"),
    token: str | None = Query(default=None),
) -> str:
    tok = x_session_token or token
    if not _validate_session_token(tok):
        raise HTTPException(status_code=401, detail="Valid per-call session_token required.")
    return tok  # type: ignore[return-value]


def _db_conn() -> sqlite3.Connection:
    return get_db_connection(DB_PATH)


DEVANAGARI_TO_ROMAN_SUFFIXES = {
    "रुपये": "rupaye",
    "रुपए": "rupaye",
    "हैं": "hain",
    "है": "hai",
    "हाँ": "haan",
    "हां": "haan",
    "नहीं": "nahi",
    "जी": "ji",
    "पर": "par",
    "के": "ke",
    "की": "ki",
    "का": "ka",
    "में": "mein",
    "से": "se",
    "को": "ko",
    "और": "aur",
    "लाख": "lakh",
    "करोड़": "crore",
    "हज़ार": "hazaar",
    "प्रतिशत": "percent",
}


def _clean_for_tts(text: str) -> str:
    """Strip markdown, brackets, and emojis before sending text to TTS while preserving Devanagari."""
    cleaned = re.sub(r"[*_#`~\[\]()]", " ", text, flags=re.UNICODE)
    cleaned = re.sub(r"[\U0001F300-\U0001FAFF]", "", cleaned, flags=re.UNICODE)
    cleaned = re.sub(r"\s+", " ", cleaned, flags=re.UNICODE).strip()
    return cleaned


def _enforce_consistent_script(text: str, turn_lang_label: str) -> str:
    """Ensure a single consistent script per turn so Sarvam TTS reads smoothly."""
    if turn_lang_label in ("Hinglish", "English"):
        for dev, rom in DEVANAGARI_TO_ROMAN_SUFFIXES.items():
            text = text.replace(dev, rom)
        text = re.sub(r"[\u0900-\u097F]+", "", text, flags=re.UNICODE)
        text = re.sub(r"\s+", " ", text, flags=re.UNICODE).strip()
    return text


MARATHI_KEYWORDS = {
    "माझे", "माझ्या", "मला", "खाते", "कार्ड", "ब्लॉक", "करा", "किती",
    "आहे", "शिल्लक", "ठेव", "व्याज", "दर", "बंद", "माहिती", "रुपये",
}


def _detect_language(text: str, stt_lang: str | None = None) -> tuple[str, str]:
    """Detect turn language (en-IN, hi-IN, gu-IN, mr-IN) from switches, script, keywords, or STT code."""
    low = text.lower()
    if any(p in low for p in ("speak in english", "talk in english", "english please", "in english")):
        return "en-IN", "English"
    if any(p in low for p in ("speak in gujarati", "talk in gujarati", "in gujarati", "gujarati mein")):
        return "gu-IN", "Gujarati"
    if any(p in low for p in ("speak in marathi", "talk in marathi", "in marathi", "marathi mein")):
        return "mr-IN", "Marathi"
    if any(p in low for p in ("speak in hindi", "talk in hindi", "hindi mein", "in hindi")):
        return "hi-IN", "Hindi"
    if "hinglish" in low:
        return "hi-IN", "Hinglish"

    if re.search(r"[\u0A80-\u0AFF]", text) or (stt_lang and stt_lang.startswith("gu")):
        return "gu-IN", "Gujarati"

    if re.search(r"[\u0900-\u097F]", text):
        dev_words = set(re.findall(r"[\u0900-\u097F]+", text))
        if (stt_lang and stt_lang.startswith("mr")) or (dev_words & MARATHI_KEYWORDS):
            return "mr-IN", "Marathi"
        return "hi-IN", "Hindi"

    if stt_lang and stt_lang.startswith("mr"):
        return "mr-IN", "Marathi"

    words = set(re.findall(r"[a-zA-Z]+", low))
    if words & HINGLISH_KEYWORDS:
        return "hi-IN", "Hinglish"

    if stt_lang and stt_lang.startswith("hi"):
        return "hi-IN", "Hindi"

    return "en-IN", "English"


KB_SYNONYMS: dict[str, list[str]] = {
    "fd": ["fixed deposit", "term deposit", "td"],
    "td": ["term deposit", "fixed deposit"],
    "sb": ["savings", "savings account"],
    "cc": ["credit card"],
    "dc": ["debit card"],
    "mf": ["mutual fund"],
    "hi": ["health insurance"],
    "li": ["life insurance"],
    "3in1": ["3-in-1", "demat", "trading"],
    "rate": ["rates", "interest", "slab", "p.a."],
    "fee": ["fees", "charges"],
}


def search_kb_files(query: str, topic: str = "all") -> dict[str, Any]:
    """Retrieve top 4 authoritative KB chunks via Hybrid RAG (BM25 + Semantic RRF)."""
    return get_retriever().search(query=query, topic=topic, top_k=4)


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "encryption": encryption_mode()}


@app.post("/api/session")
@app.get("/api/session")
def create_session_token() -> dict[str, str]:
    """Issue a per-call session_token required for WebSocket and API calls."""
    token = _issue_session_token()
    return {"session_token": token, "encryption_mode": encryption_mode()}


@app.get("/api/kb-sources")
def list_kb_sources(
    x_session_token: str | None = Header(default=None, alias="X-Session-Token"),
    token: str | None = Query(default=None),
) -> dict[str, Any]:
    """Return official KB index and source files."""
    _require_session_token(x_session_token=x_session_token, token=token)
    return load_kb_index(KB_INDEX_PATH)


@app.get("/api/customers")
def list_customers(
    limit: int = 25,
    x_session_token: str | None = Header(default=None, alias="X-Session-Token"),
    token: str | None = Query(default=None),
) -> list[dict[str, Any]]:
    """Return masked customer summaries from SQLite."""
    _require_session_token(x_session_token=x_session_token, token=token)
    with _db_conn() as conn:
        rows = conn.execute(
            """
            SELECT "CIF ID", "Customer Name", "Mobile No", "Savings Acct 1",
                   "Savings Acct 1 Type", "Balance 1", "Debit Card Last4",
                   "Debit Card Status", "ECOM", "POS", "ATM"
            FROM customer_master LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [
        {
            "cif_id": r["CIF ID"],
            "name": r["Customer Name"],
            "mobile": mask_number(r["Mobile No"]),
            "sa1": mask_number(r["Savings Acct 1"]),
            "sa1_type": r["Savings Acct 1 Type"],
            "sa1_balance": r["Balance 1"],
            "debit_card": mask_number(r["Debit Card Last4"]),
            "debit_card_status": r["Debit Card Status"],
            "ecom_status": r["ECOM"],
            "pos_status": r["POS"],
            "atm_status": r["ATM"],
        }
        for r in rows
    ]


@app.get("/api/audit-logs")
def list_audit_logs(
    limit: int = 50,
    x_session_token: str | None = Header(default=None, alias="X-Session-Token"),
    token: str | None = Query(default=None),
) -> list[dict[str, Any]]:
    """Return recent interaction audit logs."""
    _require_session_token(x_session_token=x_session_token, token=token)
    with _db_conn() as conn:
        ensure_runtime_tables(conn)
        rows = conn.execute(
            "SELECT id, timestamp, session_id, cif_id, state, action, details FROM interaction_audit_logs ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [dict(r) for r in rows]


@app.get("/api/reports/summary")
def reports_summary() -> dict[str, Any]:
    """Return reporting KPIs from v_reporting_summary, v_high_friction_journeys, and recent calls."""
    return get_reporting_summary(DB_PATH)


@app.get("/api/audit/{session_id}/export")
def export_audit_trail(
    session_id: str,
    format: str = Query(default="json", pattern="^(json|csv)$"),
) -> Response:
    """Export complete traceable audit trail (session, redacted transcripts, turn_metrics, security logs) as JSON or CSV."""
    audit_data = export_session_audit(session_id, DB_PATH)
    if format == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["record_type", "timestamp", "role_or_action", "state_or_lang", "details_or_text", "extra"])
        for t in audit_data.get("chat_transcripts", []):
            writer.writerow(["transcript", t["created_at"], t["role"], t["language"], t["text"], ""])
        for m in audit_data.get("turn_metrics", []):
            writer.writerow([
                "turn_metric",
                m["created_at"],
                f"turn_{m['turn_number']}:{m['intent']}",
                f"{m['auth_state']}/{m['outcome']}",
                f"ttfr={m['ttfr_ms']}ms total={m['total_turn_ms']}ms",
                f"stt={m['stt_ms']} rag={m['rag_ms']} llm={m['llm_ms']} db={m['db_ms']} tts={m['tts_ms']}",
            ])
        for s in audit_data.get("security_audit_logs", []):
            writer.writerow(["security_audit", s["timestamp"], s["action"], s["state"], s["details"], s["cif_id"] or ""])
        for r in audit_data.get("call_recordings", []):
            writer.writerow(["recording", r["created_at"], f"turn_{r['turn_index']}", r["mime_type"], r["file_path"], ""])
        return Response(
            content=buf.getvalue(),
            media_type="text/csv",
            headers={"Content-Disposition": f'attachment; filename="audit_{session_id}.csv"'},
        )
    return Response(
        content=json.dumps(audit_data, indent=2, ensure_ascii=False),
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="audit_{session_id}.json"'},
    )


GREETING_TEXT = "Hello, welcome to AU Small Finance Bank, how can I help you today?"
_SARVAM_HTTP_CLIENT: httpx.AsyncClient | None = None
_SARVAM_ASYNC_CLIENT: Any | None = None
_WARMED_GREETING_TTS: dict[str, Any] | None = None


def _get_sarvam_async_client() -> Any | None:
    """Return a persistent AsyncSarvamAI client backed by a warm httpx.AsyncClient pool."""
    global _SARVAM_HTTP_CLIENT, _SARVAM_ASYNC_CLIENT
    sarvam_key = os.getenv("SARVAM_API_KEY", "").strip()
    if not sarvam_key:
        return None
    if _SARVAM_ASYNC_CLIENT is None:
        from sarvamai import AsyncSarvamAI

        _SARVAM_HTTP_CLIENT = httpx.AsyncClient(
            timeout=25.0,
            limits=httpx.Limits(max_keepalive_connections=20, max_connections=40),
        )
        _SARVAM_ASYNC_CLIENT = AsyncSarvamAI(
            api_subscription_key=sarvam_key,
            httpx_client=_SARVAM_HTTP_CLIENT,
        )
    return _SARVAM_ASYNC_CLIENT


def _split_sentences_for_tts(text: str) -> list[str]:
    """Split multi-sentence text by ., ।, ?, ! for parallel TTS synthesis."""
    parts = [p.strip() for p in re.split(r"(?<=[.।?!])\s+", text, flags=re.UNICODE) if p.strip()]
    if len(parts) <= 1:
        return parts or ([text] if text else [])
    merged: list[str] = []
    for part in parts:
        if merged and len(part) < 12:
            merged[-1] = f"{merged[-1]} {part}".strip()
        else:
            merged.append(part)
    return merged


def _concat_wav_base64(b64_clips: list[str]) -> str | None:
    """Concatenate multiple base64 WAV clips with matching PCM params into one seamless WAV."""
    if not b64_clips:
        return None
    if len(b64_clips) == 1:
        return b64_clips[0]
    try:
        frames: list[bytes] = []
        base_params: tuple[int, int, int] | None = None
        for b64 in b64_clips:
            raw = base64.b64decode(b64)
            with wave.open(io.BytesIO(raw), "rb") as w_in:
                params = (w_in.getnchannels(), w_in.getsampwidth(), w_in.getframerate())
                if base_params is None:
                    base_params = params
                elif params != base_params:
                    return None
                frames.append(w_in.readframes(w_in.getnframes()))
        if base_params is None:
            return None
        out_buf = io.BytesIO()
        with wave.open(out_buf, "wb") as w_out:
            w_out.setnchannels(base_params[0])
            w_out.setsampwidth(base_params[1])
            w_out.setframerate(base_params[2])
            for chunk in frames:
                w_out.writeframes(chunk)
        return base64.b64encode(out_buf.getvalue()).decode("ascii")
    except Exception:
        return None


async def _synthesize_tts(text: str, language_code: str = "hi-IN") -> dict[str, Any]:
    """Generate WAV audio via parallel sentence-level Sarvam AI TTS over a warm HTTP pool."""
    clean_text = _clean_for_tts(text)
    client = _get_sarvam_async_client()
    if client is None or not clean_text:
        return {"event": "tts_audio", "format": "fallback_text", "text": clean_text, "audio_base64": None, "audio_clips": []}

    sentences = _split_sentences_for_tts(clean_text[:500])

    async def _synth_sentence(sentence: str) -> str | None:
        resp = await client.text_to_speech.convert(
            text=sentence[:500],
            language_code=language_code,
            speaker="priya",
            model="bulbul:v3",
            speech_sample_rate=16000,
            enable_preprocessing=True,
            enable_cached_responses=True,
            output_audio_codec="wav",
        )
        audios = getattr(resp, "audios", None) or (resp.get("audios") if isinstance(resp, dict) else None)
        return audios[0] if audios else None

    try:
        t0 = time.perf_counter()
        results = await asyncio.gather(*[_synth_sentence(s) for s in sentences], return_exceptions=True)
        clips = [r for r in results if isinstance(r, str) and r]
        if clips:
            combined_b64 = _concat_wav_base64(clips)
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0)
            print(f"[SARVAM TTS OK] lang={language_code} sentences={len(sentences)} time={elapsed_ms}ms bytes={len(combined_b64 or clips[0])}")
            return {
                "event": "tts_audio",
                "format": "wav",
                "text": clean_text,
                "audio_base64": combined_b64 or clips[0],
                "audio_clips": clips if combined_b64 is None else [],
            }
        errors = [r for r in results if isinstance(r, Exception)]
        if errors:
            print(f"[SARVAM TTS ERROR] {errors[0]}")
    except Exception as exc:
        print(f"[SARVAM TTS ERROR] {exc}")

    return {"event": "tts_audio", "format": "fallback_text", "text": clean_text, "audio_base64": None, "audio_clips": []}


@app.on_event("startup")
async def _warm_sarvam_tts() -> None:
    """Introspect SQLite schemas and pre-warm persistent Sarvam TLS connection + greeting audio."""
    global _WARMED_GREETING_TTS
    try:
        introspect_schemas(DB_PATH)
    except Exception as db_exc:
        print(f"[DB SCHEMA INTROSPECT WARN] {db_exc}")
    try:
        _WARMED_GREETING_TTS = await _synthesize_tts(GREETING_TEXT, "en-IN")
    except Exception as exc:
        print(f"[SARVAM WARMUP WARN] {exc}")


@app.on_event("shutdown")
async def _close_sarvam_http() -> None:
    """Close persistent Sarvam httpx.AsyncClient cleanly."""
    global _SARVAM_HTTP_CLIENT, _SARVAM_ASYNC_CLIENT
    if _SARVAM_HTTP_CLIENT is not None:
        await _SARVAM_HTTP_CLIENT.aclose()
        _SARVAM_HTTP_CLIENT = None
        _SARVAM_ASYNC_CLIENT = None


async def _transcribe_stt(audio_base64: str, mime_type: str = "audio/webm") -> tuple[str, str | None]:
    """Transcribe audio via Sarvam AI STT (saaras:v4) with auto-detect (language_code='unknown')."""
    sarvam_key = os.getenv("SARVAM_API_KEY", "").strip()
    if not sarvam_key or not audio_base64:
        return "", None
    try:
        from sarvamai import SarvamAI

        b64_payload = audio_base64.split(",", 1)[-1] if "," in audio_base64 else audio_base64
        audio_bytes = base64.b64decode(b64_payload)
        if len(audio_bytes) == 0:
            print("[SARVAM STT ERROR] Empty audio bytes received")
            return "", None

        clean_mime = (mime_type or "audio/webm").split(";")[0].strip()
        ext = "wav" if "wav" in clean_mime else "webm"
        filename = f"audio.{ext}"

        def _call_stt() -> tuple[str, str | None]:
            client = SarvamAI(api_subscription_key=sarvam_key)
            resp = client.speech_to_text.transcribe(
                file=(filename, io.BytesIO(audio_bytes), clean_mime),
                language_code="unknown",
                model="saaras:v4",
                mode="codemix",
            )
            transcript = getattr(resp, "transcript", "") or (resp.get("transcript", "") if isinstance(resp, dict) else "")
            lang = getattr(resp, "language_code", None) or (resp.get("language_code") if isinstance(resp, dict) else None)
            return transcript, lang

        transcript, lang = await asyncio.to_thread(_call_stt)
        print(f"[SARVAM STT OK] bytes={len(audio_bytes)} lang={lang} transcript={transcript!r}")
        return transcript, lang
    except Exception as exc:
        print(f"[SARVAM STT ERROR] {exc}")
        return "", None


def _guard_event(guard: SessionGuard, hints: list[str] | None = None) -> dict[str, Any]:
    """Build a guard_update WebSocket event payload."""
    is_otp_stage = guard.state in {SessionState.ASK_OTP, SessionState.OTP_SENT}
    return {
        "event": "guard_update",
        "state": guard.state.value,
        "cif_id": guard.cif_id,
        "active_otp": "123456" if (is_otp_stage and guard.cif_id == "CIF9999") else None,
        "pending_action": guard.pending_action,
        "proactive_advisory_hints": hints if hints is not None else [],
    }


def _sanitize_json_val(val: Any) -> Any:
    """Convert NaN floats to None so JSON serialization is always valid."""
    if isinstance(val, float) and math.isnan(val):
        return None
    return val


def _load_authenticated_context(guard: SessionGuard) -> dict[str, Any]:
    """Load authenticated customer's schema-normalized masked profile, transactions, and hints."""
    guard.require_authenticated()
    row = safe_fetch_customer(guard.cif_id or "", DB_PATH)
    if not row:
        return {"error": "Customer record not found."}
    with _db_conn() as conn:
        mapping_rows = conn.execute("SELECT * FROM acct_debit_card_mapping").fetchall()
        card_map = {
            str(m["Account Type"]): str(m["Debit Card"])
            for m in mapping_rows
            if m["Account Type"] and m["Debit Card"]
        }
    accounts = []
    txns_by_acct: dict[str, list[dict[str, Any]]] = {}
    for idx in (1, 2, 3):
        num = row.get(f"Savings Acct {idx}")
        if num and str(num).lower() != "nan":
            sa_type = row.get(f"Savings Acct {idx} Type")
            acct_str = str(num)
            accounts.append({
                "slot": f"SA{idx}",
                "account_number": acct_str,
                "account_masked": mask_number(acct_str),
                "type": sa_type,
                "balance": row.get(f"Balance {idx}"),
                "mapped_debit_card": card_map.get(str(sa_type or "")),
            })
            txns_by_acct[mask_number(acct_str)] = safe_fetch_transactions(acct_str, limit=5, db_path=DB_PATH)
    hints = guard.get_proactive_advisory_hints(row)
    return strip_credential_fields({
        "name": row.get("Customer Name"),
        "cif_id": row.get("CIF ID"),
        "savings_accounts": accounts,
        "recent_transactions": txns_by_acct,
        "fd_balance": row.get("FD Balance"),
        "fd_interest_rate": row.get("FD Interest Rate"),
        "fd_maturity_date": row.get("FD Maturity Date"),
        "loan_balance": row.get("Loan Balance"),
        "emi_amount": row.get("EMI Amount"),
        "emi_due_date": row.get("Emi Due Date"),
        "debit_card": mask_number(row.get("Debit Card Last4")),
        "debit_card_status": row.get("Debit Card Status"),
        "ecom_status": row.get("ECOM"),
        "pos_status": row.get("POS"),
        "atm_status": row.get("ATM"),
        "credit_card": mask_number(row.get("Credit Card Last4")),
        "credit_card_type": row.get("Credit Card Type"),
        "credit_card_outstanding": row.get("CC Outstanding"),
        "credit_card_due_date": row.get("CC Due Date"),
        "proactive_advisory_hints": hints,
    })


def _format_kb_excerpts(kb_hit: dict[str, Any], max_chars: int = 7500) -> str:
    """Format retrieved KB excerpts clearly with source, doc_type, product, and discontinuation tags."""
    meta_list = kb_hit.get("metadata") or []
    parts: list[str] = []
    for item in kb_hit.get("results") or []:
        src = item.get("source_file") or "KB"
        matching_meta = [m for m in meta_list if m.get("source_file") == src]
        prods = ", ".join(dict.fromkeys(m.get("product_name") or "" for m in matching_meta if m.get("product_name")))
        dtypes = ", ".join(dict.fromkeys(m.get("doc_type") or "" for m in matching_meta if m.get("doc_type")))
        disc = " [DISCONTINUED]" if any(m.get("is_discontinued") for m in matching_meta) else ""
        header = f"[{src} | Products: {prods or 'General'} | Types: {dtypes or 'product_kb'}{disc}]"
        excerpts = "\n\n".join(ex.strip() for ex in (item.get("excerpts") or []) if ex and ex.strip())
        if excerpts:
            parts.append(f"{header}\n{excerpts}")
    joined = "\n\n---\n\n".join(parts)
    return joined[:max_chars]


def _scope_context_to_query(ctx_data: dict[str, Any], query: str | None) -> dict[str, Any]:
    """Minimise post-auth customer payload strictly to the domain(s) the caller asked about."""
    full_name = str(ctx_data.get("name") or "Customer").strip()
    first_name = full_name.split()[0] if full_name else "Customer"
    low = (query or "").lower()
    scoped: dict[str, Any] = {"name": full_name, "first_name": first_name}

    if any(k in low for k in ("balance", "savings", "salary", "account balance", "khata")):
        scoped["savings_accounts"] = ctx_data.get("savings_accounts")
    if any(k in low for k in ("transaction", "statement", "last 5", "recent", "spent", "len den")):
        scoped["recent_transactions"] = ctx_data.get("recent_transactions")
    if any(k in low for k in ("fd", "fixed deposit", "maturity")):
        scoped["fd_balance"] = ctx_data.get("fd_balance")
        scoped["fd_interest_rate"] = ctx_data.get("fd_interest_rate")
        scoped["fd_maturity_date"] = ctx_data.get("fd_maturity_date")
    if any(k in low for k in ("loan", "emi")):
        scoped["loan_balance"] = ctx_data.get("loan_balance")
        scoped["emi_amount"] = ctx_data.get("emi_amount")
        scoped["emi_due_date"] = ctx_data.get("emi_due_date")
    if any(k in low for k in ("credit card", "outstanding", "cc ", "6712")):
        scoped["credit_card"] = ctx_data.get("credit_card")
        scoped["credit_card_type"] = ctx_data.get("credit_card_type")
        scoped["credit_card_outstanding"] = ctx_data.get("credit_card_outstanding")
        scoped["credit_card_due_date"] = ctx_data.get("credit_card_due_date")
    if any(k in low for k in ("debit", "ecom", "pos", "atm", "block", "unblock", "freeze", "card", "9999")):
        scoped["debit_card"] = ctx_data.get("debit_card")
        scoped["debit_card_status"] = ctx_data.get("debit_card_status")
        scoped["ecom_status"] = ctx_data.get("ecom_status")
        scoped["pos_status"] = ctx_data.get("pos_status")
        scoped["atm_status"] = ctx_data.get("atm_status")
        if "credit" not in low:
            scoped.setdefault("credit_card", ctx_data.get("credit_card"))
            scoped.setdefault("credit_card_type", ctx_data.get("credit_card_type"))

    if len(scoped) <= 2:
        # Fallback if a specific query used unfamiliar wording: expose savings accounts only, not loans/CC/hints
        scoped["savings_accounts"] = ctx_data.get("savings_accounts")
    return scoped


def _post_auth_greeting(first_name: str, turn_lang_code: str, turn_lang_label: str) -> str:
    """Return a warm, concise post-auth greeting by name with zero unprompted account dump."""
    name = first_name or "there"
    if turn_lang_code == "gu-IN":
        return f"ચકાસણી માટે આભાર, {name}. તમે સાઇન ઇન થઈ ગયા છો—આજે હું તમારા ખાતામાં કેવી રીતે મદદ કરી શકું?"
    if turn_lang_code == "mr-IN":
        return f"पडताळणीसाठी धन्यवाद, {name}. तुम्ही साइन इन झाला आहात—आज मी तुमच्या खात्याबाबत कशी मदत करू शकते?"
    if turn_lang_label == "Hindi":
        return f"सत्यापन के लिए धन्यवाद, {name}। आप साइन इन हो चुके हैं—आज मैं आपके खाते में आपकी क्या मदद कर सकता हूँ?"
    if turn_lang_code == "hi-IN":
        return f"Verify karne ke liye dhanyavaad, {name}. Aap sign in ho gaye hain—aaj main aapke account mein kya madad kar sakta hoon?"
    return f"Thank you for verifying, {name}. How can I help you with your account today?"


def _mobile_retry_prompt(turn_lang_code: str, turn_lang_label: str) -> str:
    if turn_lang_code == "gu-IN":
        return "માફ કરશો, આ મોબાઇલ નંબર અમારા રેકોર્ડમાં મળ્યો નથી. કૃપા કરીને તપાસીને તમારો રજિસ્ટર્ડ 10-અંકનો મોબાઇલ નંબર ફરીથી જણાવો."
    if turn_lang_code == "mr-IN":
        return "माफ करा, हा मोबाइल नंबर आमच्या रेकॉर्डमध्ये सापडला नाही. कृपया तपासून तुमचा नोंदणीकृत 10-अंकी मोबाइल नंबर पुन्हा सांगा."
    if turn_lang_label == "Hindi":
        return "माफ़ कीजिए, यह मोबाइल नंबर हमारे रिकॉर्ड में नहीं मिला। कृपया जांच कर अपना पंजीकृत 10 अंकों का मोबाइल नंबर दोबारा बताइए।"
    if turn_lang_code == "hi-IN":
        return "Maaf kijiye, yeh mobile number humare record mein nahi mila. Kripya check karke apna registered 10-digit mobile number dubara batayein."
    return "I could not find that mobile number in our records. Could you please double-check and share your registered 10-digit mobile number again?"


def _offer_new_account_prompt(turn_lang_code: str, turn_lang_label: str) -> str:
    if turn_lang_code == "gu-IN":
        return "આ મોબાઇલ નંબર AU Small Finance Bank ખાતા સાથે લિંક થયેલ નથી. શું તમે AU Small Finance Bank માં નવું ખાતું ખોલવા માંગો છો?"
    if turn_lang_code == "mr-IN":
        return "हा मोबाइल नंबर AU Small Finance Bank खात्याशी जोडलेला नाही. तुम्हाला AU Small Finance Bank मध्ये नवीन खाते उघडायचे आहे का?"
    if turn_lang_label == "Hindi":
        return "यह मोबाइल नंबर AU Small Finance Bank खाते से लिंक नहीं है। क्या आप AU Small Finance Bank में नया खाता खोलना चाहेंगे?"
    if turn_lang_code == "hi-IN":
        return "Yeh mobile number AU Small Finance Bank account se linked nahi hai. Kya aap AU Small Finance Bank mein naya account kholna chahenge?"
    return "This mobile number is not linked to an AU Small Finance Bank account. Would you like to open a new account with AU Small Finance Bank?"


def _new_account_process_reply(turn_lang_code: str, turn_lang_label: str) -> str:
    if turn_lang_code == "gu-IN":
        return "AU Digital Savings Account ખોલવા માટે તમારી ઉંમર 18 વર્ષથી વધુ અને ભારતીય નાગરિક હોવી જરૂરી છે, તેમજ Aadhaar Card અને PAN Card હોવા જરૂરી છે. તમે Aadhaar OTP સાથે ઓનલાઇન Video KYC પૂર્ણ કરી શકો છો અથવા નજીકની AU શાખા કે Video Banking દ્વારા ખાતું ખોલાવી શકો છો. શું હું તમને અન્ય કોઈ પ્રશ્નમાં મદદ કરી શકું?"
    if turn_lang_code == "mr-IN":
        return "AU Digital Savings Account उघडण्यासाठी तुम्ही 18 वर्षांवरील भारतीय नागरिक असणे आवश्यक आहे आणि Aadhaar Card व PAN Card लागते. तुम्ही Aadhaar OTP सह ऑनलाइन Video KYC पूर्ण करू शकता किंवा जवळच्या AU शाखेत किंवा Video Banking द्वारे खाते उघडू शकता. मी तुम्हाला इतर कोणत्याही प्रश्नाबाबत मदत करू शकते का?"
    if turn_lang_label == "Hindi":
        return "AU Digital Savings Account खोलने के लिए आपकी आयु 18 वर्ष से अधिक और भारतीय नागरिक होना आवश्यक है, साथ ही Aadhaar Card और PAN Card जरूरी हैं। आप Aadhaar OTP के साथ ऑनलाइन Video KYC पूरा कर सकते हैं या नजदीकी AU शाखा अथवा Video Banking से खाता खुलवा सकते हैं। क्या मैं आपकी किसी अन्य जानकारी में मदद कर सकता हूँ?"
    if turn_lang_code == "hi-IN":
        return "AU Digital Savings Account kholne ke liye aapki age 18 plus aur Indian citizen hona zaroori hai, aur Aadhaar Card tatha PAN Card chahiye hote hain. Aap Aadhaar OTP ke saath online Video KYC complete kar sakte hain ya nazdiki AU branch ya Video Banking ke zariye khata khulwa sakte hain. Kya main kisi aur sawal mein madad kar sakta hoon?"
    return "To open an AU Digital Savings Account, you must be an Indian citizen aged 18 or above with a valid Aadhaar Card and PAN Card. You can complete online Video KYC using Aadhaar OTP, or visit an AU branch or use Video Banking to open your account. How else may I help you today?"


def _offer_declined_reply(turn_lang_code: str, turn_lang_label: str) -> str:
    if turn_lang_code == "gu-IN":
        return "કોઈ વાંધો નહીં. હું તમને બીજી કઈ રીતે મદદ કરી શકું?"
    if turn_lang_code == "mr-IN":
        return "काही हरकत नाही. मी तुम्हाला आणखी कशी मदत करू शकते?"
    if turn_lang_code == "hi-IN" or turn_lang_label in {"Hindi", "Hinglish"}:
        return "कोई बात नहीं। मैं और कैसे आपकी सहायता कर सकती हूँ?"
    return "No problem. How else may I assist you today?"


def _credential_refusal_reply(turn_lang_code: str, turn_lang_label: str) -> str:
    """Refuse PIN/password/MPIN/TPIN/CVV/OTP disclosure safely and direct to AU 0101 App / NetBanking / branch."""
    if turn_lang_code == "gu-IN":
        return "તમારી સુરક્ષા માટે, હું તમારો PIN, પાસવર્ડ, CVV અથવા OTP જોઈ કે શેર કરી શકતો નથી. તમે તેને AU 0101 App, NetBanking અથવા AU Bank શાખા દ્વારા સુરક્ષિત રીતે રીસેટ કરી શકો છો."
    if turn_lang_code == "mr-IN":
        return "तुमच्या सुरक्षिततेसाठी, मी तुमचा PIN, पासवर्ड, CVV किंवा OTP पाहू किंवा शेअर करू शकत नाही. तुम्ही तो AU 0101 App, NetBanking किंवा AU Bank शाखेद्वारे सुरक्षितपणे रीसेट करू शकता."
    if turn_lang_label == "Hindi":
        return "आपकी सुरक्षा के लिए, मैं आपका पिन, पासवर्ड, सीवीवी या ओटीपी देख या साझा नहीं कर सकता। आप इसे AU 0101 App, NetBanking या AU Bank शाखा के माध्यम से सुरक्षित रूप से रीसेट कर सकते हैं।"
    if turn_lang_code == "hi-IN":
        return "Aapki suraksha ke liye, main aapka PIN, password, CVV ya OTP dekh ya share nahi kar sakta. Aap ise AU 0101 App, NetBanking ya AU Bank branch ke zariye safely reset kar sakte hain."
    return "For your security, I cannot view or share your PIN, password, CVV, or OTP. You can reset it safely using the AU 0101 App, NetBanking, or at an AU Bank branch."


def _ask_escalation_reason_prompt(turn_lang_code: str, turn_lang_label: str, is_reask: bool = False) -> str:
    """Ask the caller what issue they need help with before transferring to a human specialist."""
    if turn_lang_code == "gu-IN":
        return (
            "કૃપા કરીને જણાવો કે તમને ખાતા, કાર્ડ અથવા વ્યવહાર સંબંધિત કઈ સમસ્યા છે, જેથી હું યોગ્ય સહાય કરી શકું."
            if is_reask
            else "ચોક્કસ, હું તમને અમારા પ્રતિનિધિ સાથે જોડતા પહેલાં જાણી શકું છું કે તમને કયા વિષય કે સમસ્યામાં મદદ જોઈએ છે?"
        )
    if turn_lang_code == "mr-IN":
        return (
            "कृपया सांगा की तुम्हाला खाते, कार्ड किंवा व्यवहाराबाबत नेमकी कोणती समस्या आहे, जेणेकरून मी योग्य ती मदत करू शकेन."
            if is_reask
            else "नक्कीच, मी तुम्हाला आमच्या अधिकाऱ्याशी जोडण्यापूर्वी मला सांगाल का की तुम्हाला कोणत्या विषयावर किंवा समस्येवर मदत हवी आहे?"
        )
    if turn_lang_label == "Hindi":
        return (
            "कृपया बताइए कि आपको किस विषय या समस्या में सहायता चाहिए, ताकि मैं आपकी सही मदद कर सकूँ।"
            if is_reask
            else "जी बिल्कुल, मैं आपको हमारे अधिकारी से जोड़ने से पहले जान सकती हूँ कि आपको किस विषय या समस्या में मदद चाहिए?"
        )
    if turn_lang_code == "hi-IN":
        return (
            "Kripya batayein ki aapko kis issue ya query mein madad chahiye, taaki main aapki sahi help kar sakun."
            if is_reask
            else "Bilkul, aapko humare bank official se connect karne se pehle kya aap bata sakte hain ki aapko kis issue mein madad chahiye?"
        )
    return (
        "Could you please share what specific issue or query you need help with so I can assist you or route you to the right desk?"
        if is_reask
        else "Sure, before I connect you to a bank official, could you please share what issue or query you need help with?"
    )


def _need_other_help_suffix(turn_lang_code: str, turn_lang_label: str) -> str:
    if turn_lang_code == "gu-IN":
        return "શું તમને બીજી કોઈ મદદની જરૂર છે?"
    if turn_lang_code == "mr-IN":
        return "तुम्हाला आणखी काही मदत हवी आहे का?"
    if turn_lang_label == "Hindi":
        return "क्या आपको कोई और सहायता चाहिए?"
    if turn_lang_code == "hi-IN":
        return "Kya aapko koi aur help chahiye?"
    return "Do you need any other help?"


def _natural_goodbye_reply(lang_code: str, lang_label: str) -> str:
    if lang_code == "gu-IN" or lang_label == "Gujarati":
        return "AU Small Finance Bank માં કૉલ કરવા બદલ આભાર. તમારો દિવસ શુભ રહે!"
    if lang_code == "mr-IN" or lang_label == "Marathi":
        return "AU Small Finance Bank मध्ये कॉल केल्याबद्दल धन्यवाद. तुमचा दिवस शुभ जावो!"
    if lang_code == "hi-IN" or lang_label in {"Hindi", "Hinglish"}:
        return "AU Small Finance Bank में कॉल करने के लिए शुक्रिया। आपका दिन शुभ हो!"
    return "Thank you for calling AU Small Finance Bank. Have a great day!"


def _inactivity_checkin_reply(lang_code: str, lang_label: str) -> str:
    if lang_code == "gu-IN" or lang_label == "Gujarati":
        return "શું તમે હજી લાઇન પર છો? શું હું તમને બીજી કોઈ મદદ કરી શકું?"
    if lang_code == "mr-IN" or lang_label == "Marathi":
        return "तुम्ही अजूनही लाईनवर आहात का? मी तुम्हाला आणखी काही मदत करू शकते का?"
    if lang_code == "hi-IN" or lang_label in {"Hindi", "Hinglish"}:
        return "क्या आप अभी भी लाइन पर हैं? क्या मैं आपकी कोई और सहायता कर सकती हूँ?"
    return "Are you still there? Let me know if I can help with anything else."


def _inactivity_timeout_reply(lang_code: str, lang_label: str) -> str:
    if lang_code == "gu-IN" or lang_label == "Gujarati":
        return "કોઈ જવાબ ન મળવાને કારણે હું આ કૉલ સમાપ્ત કરી રહી છું. AU Small Finance Bank માં કૉલ કરવા બદલ આભાર!"
    if lang_code == "mr-IN" or lang_label == "Marathi":
        return "कोणताही प्रतिसाद न मिळाल्यामुळे मी हा कॉल समाप्त करत आहे. AU Small Finance Bank मध्ये कॉल केल्याबद्दल धन्यवाद!"
    if lang_code == "hi-IN" or lang_label in {"Hindi", "Hinglish"}:
        return "कोई उत्तर न मिलने के कारण मैं यह कॉल समाप्त कर रही हूँ। AU Small Finance Bank में कॉल करने के लिए शुक्रिया!"
    return "Since I did not hear a response, I am ending this call. Thank you for calling AU Small Finance Bank!"


def normalize_stt_transcript(text: str) -> str:
    """Deterministically normalize common Indian banking STT phonetic mishearings."""
    if not text:
        return text
    norm = re.sub(r"\s+", " ", text).strip()
    norm = re.sub(r"\b4\s*1\s+year\b|\b41\s+year\b", "for 1 year", norm, flags=re.I)
    norm = re.sub(r"\bsee\s+if\b|\bc[\s.]+i[\s.]+f\b|\bcif\b", "CIF", norm, flags=re.I)
    norm = re.sub(r"\bo[\s.]+t[\s.]+p\b", "OTP", norm, flags=re.I)
    norm = re.sub(r"\bf[\s.]+d\b", "FD", norm, flags=re.I)
    norm = re.sub(r"\ba[\s.]+u\b", "AU", norm, flags=re.I)
    norm = re.sub(r"\broyalt(?:y|ies)\s+(account|savings)\b", r"Royale \1", norm, flags=re.I)
    norm = re.sub(r"\broyal\s+(account|savings)\b", r"Royale \1", norm, flags=re.I)
    return norm


def _unclear_retry_reply(lang_code: str, lang_label: str) -> str:
    if lang_code == "gu-IN" or lang_label == "Gujarati":
        return "માફ કરશો, અવાજ સ્પષ્ટ નહોતો—શું તમે કૃપા કરીને ફરીથી કહી શકો છો?"
    if lang_code == "mr-IN" or lang_label == "Marathi":
        return "माफ करा, आवाज स्पष्ट नव्हता—कृपया पुन्हा सांगू शकाल का?"
    if lang_code == "hi-IN" or lang_label in {"Hindi", "Hinglish"}:
        return "माफ़ कीजिए, आवाज़ साफ़ नहीं आ रही थी—क्या आप कृपया दोबारा बोल सकते हैं?"
    return "Sorry, the line was a bit noisy—could you please repeat that?"


def _unclear_closing_reply(lang_code: str, lang_label: str) -> str:
    if lang_code == "gu-IN" or lang_label == "Gujarati":
        return "માફ કરશો, સ્પષ્ટ અવાજ ન હોવાને કારણે હું તમારી મદદ કરી શકતી નથી. કૃપા કરીને શાંત જગ્યાએથી ફરીથી કૉલ કરો. AU Small Finance Bank માં કૉલ કરવા બદલ આભાર!"
    if lang_code == "mr-IN" or lang_label == "Marathi":
        return "माफ करा, स्पष्ट आवाज नसल्यामुळे मी तुम्हाला मदत करू शकत नाही. कृपया शांत ठिकाणाहून पुन्हा कॉल करा. AU Small Finance Bank मध्ये कॉल केल्याबद्दल धन्यवाद!"
    if lang_code == "hi-IN" or lang_label in {"Hindi", "Hinglish"}:
        return "माफ़ कीजिए, साफ़ आवाज़ न होने के कारण मैं आपकी सहायता नहीं कर पा रही हूँ। कृपया शोर कम करके दोबारा कॉल कीजिए। AU Small Finance Bank में कॉल करने के लिए धन्यवाद!"
    return "Sorry, due to unclear audio I am unable to assist you right now. Please move to a quieter place and try calling again. Thank you for calling AU Small Finance Bank!"


def _resolve_sticky_language(
    raw_user_text: str,
    stt_lang: str | None,
    session_lang_code: str,
    session_lang_label: str,
    session_lang_locked: bool,
) -> tuple[str, str, bool]:
    """Keep detected language sticky for short utterances (<= 3 words) so noisy clips do not flip language."""
    if re.fullmatch(r"[\d\s\-+]+", raw_user_text.strip()):
        return session_lang_code, session_lang_label, session_lang_locked
    cleaned = re.sub(r"[.,।?!]+", " ", raw_user_text).strip()
    tokens = [t for t in cleaned.split() if t]
    explicit_switch = any(
        k in cleaned.lower()
        for k in ("hindi", "english", "hinglish", "inglish", "gujarati", "marathi", "हिंदी", "मराठी", "ગુજરાતી")
    )
    if session_lang_locked and len(tokens) <= 3 and not explicit_switch:
        return session_lang_code, session_lang_label, True
    detected_code, detected_label = _detect_language(raw_user_text, stt_lang)
    return detected_code, detected_label, True


def _technical_error_fallback(guard: SessionGuard, lang_code: str, lang_label: str) -> str:
    """2-strike technical-error fallback: 1st asks to repeat (no specialist offer), 2nd directs to AU 0101 App."""
    err_count = guard.record_tech_error()
    is_hi = lang_code == "hi-IN" or lang_label in {"Hindi", "Hinglish"}
    is_gu = lang_code == "gu-IN" or lang_label == "Gujarati"
    is_mr = lang_code == "mr-IN" or lang_label == "Marathi"

    if err_count == 1:
        if is_gu:
            return "માફ કરશો, થોડી ટેકનિકલ ખામી આવી હતી—શું તમે કૃપા કરીને તમારો પ્રશ્ન ફરીથી કહી શકો છો?"
        if is_mr:
            return "माफ करा, थोडी तांत्रिक अडचण आली होती—कृपया तुमचा प्रश्न पुन्हा सांगू शकाल का?"
        if is_hi:
            return "माफ़ कीजिए, अभी थोड़ी तकनीकी दिक्कत आ गई थी—क्या आप कृपया अपना सवाल दोबारा बोल सकते हैं?"
        return "Sorry, I hit a brief technical glitch—could you please repeat your question?"

    # 2nd consecutive error: only offer transfer if last_known_issue is already known; otherwise direct to AU 0101 App
    if guard.last_known_issue:
        dept = SessionGuard.resolve_transfer_department(guard.last_known_issue)
        return _stage_transfer_confirm(guard, dept, guard.last_known_issue, lang_label, empathetic=True)
    if is_gu:
        return "માફ કરશો, હમણાં સિસ્ટમ ઉપલબ્ધ નથી. કૃપા કરીને થોડી વાર પછી ફરી પ્રયાસ કરો અથવા AU 0101 App નો ઉપયોગ કરો."
    if is_mr:
        return "माफ करा, सध्या सिस्टम उपलब्ध नाही. कृपया थोड्या वेळाने पुन्हा प्रयत्न करा किंवा AU 0101 App वापरा."
    if is_hi:
        return "माफ़ कीजिए, अभी तकनीकी समस्या बनी हुई है। कृपया कुछ समय बाद दोबारा प्रयास करें या AU 0101 App का उपयोग करें।"
    return "Sorry, I am still unable to process that right now. Please try again shortly or use the AU 0101 App."


def _handle_unclear_turn(
    guard: SessionGuard,
    raw_user_text: str,
    lang_code: str,
    lang_label: str,
) -> tuple[str, str]:
    """2-strike unclear audio handler: returns ('OK', '') or ('RETRY'/'END_POOR_AUDIO', reply_text)."""
    if SessionGuard.is_unclear_transcript(raw_user_text):
        strike = guard.record_unclear_turn()
        if strike == 1:
            return "RETRY", _unclear_retry_reply(lang_code, lang_label)
        return "END_POOR_AUDIO", _unclear_closing_reply(lang_code, lang_label)
    guard.reset_unclear_turns()
    return "OK", ""


def _stage_transfer_confirm(
    guard: SessionGuard,
    department: str,
    reason: str,
    lang_label: str,
    empathetic: bool = False,
) -> str:
    """Stage Yes/No transfer confirmation for a specific department without transferring immediately."""
    guard.awaiting_transfer_confirm = True
    guard.pending_transfer_department = department
    guard.pending_transfer_reason = reason
    if reason and not guard.last_known_issue:
        guard.last_known_issue = reason
    guard._audit("AWAITING_TRANSFER_CONFIRM", f"dept={department}")
    prompt = SessionGuard.build_transfer_confirm_prompt(department, lang_label)
    if not empathetic:
        return prompt
    lang_low = (lang_label or "English").strip().lower()
    if lang_low in {"hindi", "hinglish"}:
        return f"मैं आपकी चिंता समझ सकता हूँ। {prompt}"
    if lang_low == "gujarati":
        return f"હું તમારી ચિંતા સમજી શકું છું. {prompt}"
    if lang_low == "marathi":
        return f"मी तुमची अडचण समजू शकतो. {prompt}"
    return f"I understand your concern. {prompt}"


def _handle_transfer_confirm_turn(
    guard: SessionGuard,
    user_text: str,
    redacted_user_text: str,
    turn_lang_code: str,
    turn_lang_label: str,
    pending_events: list[dict[str, Any]],
) -> tuple[bool, str]:
    """Handle caller Yes/No reply when awaiting_transfer_confirm=True. Returns (handled, reply_text)."""
    if not guard.awaiting_transfer_confirm:
        return False, ""
    decision = SessionGuard.match_transfer_confirm_reply(user_text)
    is_yes = decision == "YES"
    is_no = decision == "NO"

    if is_yes and not is_no:
        dept = guard.pending_transfer_department or "General Banking Support"
        reason = guard.pending_transfer_reason or guard.last_known_issue or "Caller confirmed transfer"
        guard.awaiting_transfer_confirm = False
        guard.explicit_human_requested = False
        esc_json = json.loads(_execute_tool(
            "escalate_to_human",
            {
                "department": dept,
                "reason": reason,
                "issue_summary": guard.last_known_issue or reason or redacted_user_text,
                "language": turn_lang_label,
            },
            guard,
            pending_events,
        ))
        ticket_id = esc_json["ticket"]["ticket_id"]
        if turn_lang_code == "gu-IN" or turn_lang_label == "Gujarati":
            return True, f"ચોક્કસ, હું તમને અમારા {dept} ના અધિકારી સાથે જોડી રહ્યો છું. તમારો ટિકિટ નંબર {ticket_id} છે."
        if turn_lang_code == "mr-IN" or turn_lang_label == "Marathi":
            return True, f"नक्कीच, मी तुम्हाला आमच्या {dept} अधिकाऱ्याशी जोडत आहे. तुमचा तिकीट क्रमांक {ticket_id} आहे."
        if turn_lang_code == "hi-IN" or turn_lang_label in {"Hindi", "Hinglish"}:
            return True, f"जी बिल्कुल, मैं आपको हमारे {dept} के अधिकारी से अभी जोड़ रहा हूँ। आपका संदर्भ टिकट नंबर {ticket_id} है।"
        return True, f"Certainly, I am connecting you to our {dept} official right away. Your reference ticket is {ticket_id}."

    if is_no and not is_yes:
        guard.awaiting_transfer_confirm = False
        guard.pending_transfer_department = ""
        guard.pending_transfer_reason = ""
        guard.explicit_human_requested = False
        if turn_lang_code == "gu-IN" or turn_lang_label == "Gujarati":
            return True, "કોઈ વાંધો નહીં. શું તમને બીજી કોઈ મદદની જરૂર છે?"
        if turn_lang_code == "mr-IN" or turn_lang_label == "Marathi":
            return True, "काही हरकत नाही. तुम्हाला आणखी काही मदत हवी आहे का?"
        if turn_lang_code == "hi-IN" or turn_lang_label in {"Hindi", "Hinglish"}:
            return True, "कोई बात नहीं। क्या आपको कोई और सहायता चाहिए?"
        return True, "No problem. Do you need any other help?"

    dept = guard.pending_transfer_department or "General Banking Support"
    return True, SessionGuard.build_transfer_confirm_prompt(dept, turn_lang_label)


def _generate_otp_for_cif(cif_id: str | None) -> str:
    """Return deterministic 123456 for trial account CIF9999 or a 6-digit OTP."""
    if cif_id == "CIF9999":
        return "123456"
    return f"{random.randint(100000, 999999)}"


def _execute_tool(
    name: str,
    args: dict[str, Any],
    guard: SessionGuard,
    pending_events: list[dict[str, Any]],
) -> str:
    """Execute a validated Groq tool call against SessionGuard and SQLite with global error shielding."""
    try:
        raw_res = _execute_tool_inner(name, args, guard, pending_events)
        try:
            parsed = json.loads(raw_res)
            return json.dumps(strip_credential_fields(parsed), ensure_ascii=False)
        except Exception:
            return raw_res
    except PermissionError:
        raise
    except Exception as exc:
        print(f"[TOOL EXECUTION ERROR] tool={name} args={args}\n{traceback.format_exc()}")
        guard._audit("TOOL_ERROR", f"{name}: {str(exc)[:160]}")
        return json.dumps({
            "error": str(exc),
            "tool": name,
            "results": [],
            "transactions": [],
        })


def _execute_tool_inner(
    name: str,
    args: dict[str, Any],
    guard: SessionGuard,
    pending_events: list[dict[str, Any]],
) -> str:
    if name not in VALID_TOOL_NAMES:
        return json.dumps({"error": "Unsupported banking operation. Offer escalate_to_human."})

    if name == "send_otp":
        ident = str(args.get("identifier", "")).strip()
        with _db_conn() as conn:
            row = conn.execute(
                'SELECT "CIF ID", "Customer Name", "Mobile No" FROM customer_master WHERE "CIF ID" = ? OR "Mobile No" = ?',
                (ident, ident),
            ).fetchone()
        if not row:
            return json.dumps({"error": "Customer not found for given CIF ID or Mobile No."})
        otp_code = _generate_otp_for_cif(row["CIF ID"])
        guard.send_otp(row["CIF ID"], otp_code=otp_code)
        pending_events.append(_guard_event(guard))
        return json.dumps({"status": "ASK_OTP", "cif_id": row["CIF ID"], "mobile_masked": mask_number(row["Mobile No"])})

    if name == "verify_otp":
        if guard.state == SessionState.AUTHENTICATED:
            ctx_data = _load_authenticated_context(guard)
            return json.dumps({"status": "AUTHENTICATED", **ctx_data})
        otp = str(args.get("otp", "")).strip()
        guard.verify_otp(otp)
        if guard.state != SessionState.AUTHENTICATED:
            return json.dumps({"status": "OTP_FAILED", "message": "Invalid OTP. Please try again."})
        ctx_data = _load_authenticated_context(guard)
        hints = ctx_data["proactive_advisory_hints"]
        pending_events.append(_guard_event(guard, hints))
        return json.dumps({"status": "AUTHENTICATED", **ctx_data})

    if name == "get_account_summary":
        guard.require_authenticated()
        ctx_data = _load_authenticated_context(guard)
        return json.dumps(ctx_data)

    if name == "get_last_transactions":
        guard.require_authenticated()
        acc = str(args.get("account_number", "")).strip()
        txns = safe_fetch_transactions(acc, limit=5, db_path=DB_PATH)
        if not txns and guard.cif_id:
            resolved = resolve_customer_entity(guard.cif_id, acc, "savings", db_path=DB_PATH)
            if resolved and resolved.get("id"):
                acc = resolved["id"]
                txns = safe_fetch_transactions(acc, limit=5, db_path=DB_PATH)
        return json.dumps({"account_masked": mask_number(acc), "transactions": txns})

    if name == "search_knowledge_base":
        return json.dumps(search_kb_files(args.get("query", ""), args.get("topic", "all")))

    if name == "request_card_or_channel_action":
        action_type = args["action_type"]
        target = str(args.get("target", "")).strip()
        if guard.cif_id and not re.fullmatch(r"\d{4}", target):
            resolved_card = resolve_customer_entity(guard.cif_id, target, "card", db_path=DB_PATH)
            if resolved_card and resolved_card.get("last4"):
                target = resolved_card["last4"]
        details = args.get("details", "")
        guard.request_action_confirmation(action_type, target, details)
        pending_events.append({
            "event": "guard_update",
            "state": guard.state.value,
            "cif_id": guard.cif_id,
            "pending_action": guard.pending_action,
            "proactive_advisory_hints": [],
        })
        return json.dumps({"status": "AWAITING_CONFIRMATION", "pending_action": guard.pending_action})

    if name == "confirm_pending_action":
        committed = guard.confirm_action(args.get("user_reply", ""))
        if not committed:
            pending_events.append({
                "event": "guard_update",
                "state": guard.state.value,
                "cif_id": guard.cif_id,
                "pending_action": None,
                "proactive_advisory_hints": [],
            })
            return json.dumps({"status": "CANCELLED"})

        details_up = committed["details"].upper()
        if committed["action_type"] == "CARD_BLOCK":
            col = "Debit Card Status"
            new_val = "TEMPORARY_BLOCKED" if "TEMP" in details_up else "BLOCKED"
        else:
            col_map = {
                "TOGGLE_ECOM": "ECOM",
                "TOGGLE_POS": "POS",
                "TOGGLE_ATM": "ATM",
            }
            col = col_map[committed["action_type"]]
            new_val = "Enabled" if "ENABLE" in details_up else "Disabled"

        with _db_conn() as conn:
            conn.execute(f'UPDATE customer_master SET "{col}" = ? WHERE "CIF ID" = ?', (new_val, guard.cif_id))
            conn.commit()
        pending_events.append({
            "event": "db_update",
            "action": committed["action_type"],
            "target": committed["target"],
            "new_value": new_val,
        })
        pending_events.append({
            "event": "guard_update",
            "state": guard.state.value,
            "cif_id": guard.cif_id,
            "pending_action": None,
            "proactive_advisory_hints": [],
        })
        return json.dumps({"status": "COMMITTED", "updated_field": col, "new_value": new_val})

    if name == "block_card":
        res = guard.block_card(
            card_last4=str(args.get("card_last4", "")),
            block_type=str(args.get("block_type", "TEMPORARY_BLOCK")),
            confirmed=bool(args.get("confirmed", False)),
            user_text=str(args.get("user_text", "")),
        )
        pending_events.append(_guard_event(guard))
        if res.get("status") == "COMMITTED":
            pending_events.append({
                "event": "db_update",
                "action": "CARD_BLOCK",
                "target": res.get("card_masked"),
                "new_value": res.get("verified_status"),
            })
        return json.dumps(res)

    if name == "get_debit_card_controls":
        return json.dumps(guard.get_debit_card_controls())

    if name == "update_debit_card_controls":
        res = guard.update_debit_card_controls(
            channel=str(args.get("channel", "")),
            enabled=bool(args.get("enabled", True)),
        )
        pending_events.append(_guard_event(guard))
        if res.get("status") == "COMMITTED":
            pending_events.append({
                "event": "db_update",
                "action": f"TOGGLE_{str(args.get('channel', '')).upper()}",
                "target": mask_number(guard.cif_id),
                "new_value": res.get("verified_value"),
            })
        return json.dumps(res)

    if name == "escalate_to_human":
        dept = args.get("department", "General Banking Support")
        if dept not in VALID_DEPARTMENTS:
            dept = SessionGuard.route_escalation_department(f"{dept} {args.get('reason', '')}")
        ticket_id = f"ESC-{uuid.uuid4().hex[:8].upper()}"
        issue_summary = args.get("issue_summary") or args.get("summary") or args.get("reason", "Customer requested human agent")
        actions_tried = args.get("actions_tried") or "Automated verification / self-service attempted"
        handoff_payload = {
            "event": "escalation_handoff",
            "department": dept,
            "ticket_id": ticket_id,
            "auth_state": guard.state.value,
            "masked_cif": mask_number(guard.cif_id) if guard.cif_id else None,
            "language": args.get("language", "English"),
            "issue_summary": issue_summary,
            "actions_tried": actions_tried,
            "next_step": f"Transfer caller to {dept} with ticket {ticket_id}",
        }
        guard._audit("ESCALATED", f"dept={dept} ticket={ticket_id} summary={issue_summary[:100]}")
        ticket = {
            "ticket_id": ticket_id,
            "department": dept,
            "reason": args.get("reason", "Customer requested human agent"),
            "cif_id": guard.cif_id,
            "session_id": guard.session_id,
            "summary": issue_summary,
            "actions_tried": actions_tried,
        }
        pending_events.append(handoff_payload)
        pending_events.append({"event": "escalation", "ticket": ticket})
        return json.dumps({"status": "ESCALATED", "handoff": handoff_payload, "ticket": ticket})

    return json.dumps({"error": "Unsupported banking operation."})


@app.websocket("/ws/call")
async def websocket_call(websocket: WebSocket) -> None:
    """Handle real-time voice/text banking session over WebSocket with reconnect resume."""
    ws_token = websocket.query_params.get("token") or websocket.headers.get("x-session-token")
    if not _validate_session_token(ws_token):
        await websocket.close(code=1008, reason="Valid session_token required")
        return

    await websocket.accept()
    req_session_id = (websocket.query_params.get("session_id") or "").strip()
    is_resumed = bool(req_session_id and req_session_id in ACTIVE_SESSIONS)

    if is_resumed:
        sess = ACTIVE_SESSIONS[req_session_id]
        session_id = req_session_id
        guard = sess["guard"]
        messages = sess["messages"]
        recording_notice_sent = sess["recording_notice_sent"]
        audio_turn_index = sess["audio_turn_index"]
        otp_attempt_timestamps = sess["otp_attempt_timestamps"]
        session_lang_code = sess["session_lang_code"]
        session_lang_label = sess["session_lang_label"]
        session_lang_locked = sess.get("session_lang_locked", False)
        inactivity_warned = sess["inactivity_warned"]
        turn_number = sess.get("turn_number", 0)
        barge_in_occurred = False
        tts_task: asyncio.Task | None = None

        hints: list[str] = []
        if guard.can_lookup_personal_data() and guard.cif_id:
            cust_row = safe_fetch_customer(guard.cif_id, DB_PATH)
            if cust_row:
                hints = guard.get_proactive_advisory_hints(cust_row)
        await websocket.send_json(_guard_event(guard, hints))
    else:
        session_id = req_session_id or uuid.uuid4().hex[:12]
        guard = SessionGuard(session_id=session_id)
        token_hash = hashlib.sha256((ws_token or "").encode("utf-8")).hexdigest()
        upsert_call_session(session_id=session_id, guard_state=guard.state.value, session_token_hash=token_hash)

        messages = [{"role": "system", "content": SYSTEM_PROMPT}]
        tts_task = None
        recording_notice_sent = False
        audio_turn_index = 0
        otp_attempt_timestamps = []
        session_lang_code = "en-IN"
        session_lang_label = "English"
        session_lang_locked = False
        inactivity_warned = False
        turn_number = 0
        barge_in_occurred = False

        ACTIVE_SESSIONS[session_id] = {
            "guard": guard,
            "messages": messages,
            "recording_notice_sent": recording_notice_sent,
            "audio_turn_index": audio_turn_index,
            "otp_attempt_timestamps": otp_attempt_timestamps,
            "session_lang_code": session_lang_code,
            "session_lang_label": session_lang_label,
            "session_lang_locked": session_lang_locked,
            "inactivity_warned": inactivity_warned,
            "turn_number": turn_number,
        }

        await websocket.send_json({
            "event": "guard_update",
            "state": guard.state.value,
            "cif_id": guard.cif_id,
            "pending_action": None,
            "proactive_advisory_hints": [],
        })

        greeting_text = GREETING_TEXT
        messages.append({"role": "assistant", "content": greeting_text})
        log_chat_transcript(session_id, "assistant", greeting_text, "English")
        greeting_tts = _WARMED_GREETING_TTS or await _synthesize_tts(greeting_text, "en-IN")
        await websocket.send_json({
            "event": "transcript",
            "role": "assistant",
            "text": greeting_text,
            "format": greeting_tts.get("format"),
            "audio_base64": greeting_tts.get("audio_base64"),
            "audio_clips": greeting_tts.get("audio_clips") or [],
        })

    def _sync_session_cache() -> None:
        if session_id in ACTIVE_SESSIONS:
            ACTIVE_SESSIONS[session_id].update({
                "recording_notice_sent": recording_notice_sent,
                "audio_turn_index": audio_turn_index,
                "session_lang_code": session_lang_code,
                "session_lang_label": session_lang_label,
                "session_lang_locked": session_lang_locked,
                "inactivity_warned": inactivity_warned,
                "turn_number": turn_number,
            })

    async def _send_call_closing(bye_text: str, reason: str, tts_lang: str, lang_label: str, stage: int | None = None) -> None:
        ACTIVE_SESSIONS.pop(session_id, None)
        guard.awaiting_closing_response = False
        bye_tts = await _synthesize_tts(bye_text, tts_lang)
        messages.append({"role": "assistant", "content": bye_text})
        log_chat_transcript(session_id, "assistant", bye_text, lang_label)
        upsert_call_session(session_id=session_id, guard_state=guard.state.value, cif_id=guard.cif_id, language=lang_label, ended=True)
        payload: dict[str, Any] = {
            "event": "transcript",
            "role": "assistant",
            "text": bye_text,
            "language": lang_label,
            "format": bye_tts.get("format"),
            "audio_base64": bye_tts.get("audio_base64"),
            "audio_clips": bye_tts.get("audio_clips") or [],
        }
        if stage is not None:
            payload["inactivity_stage"] = stage
        await websocket.send_json(payload)
        await websocket.send_json({"type": "call_ended", "event": "call_ended", "reason": reason})

    try:
        while True:
            raw = await websocket.receive_json()
            msg_type = raw.get("type") or raw.get("event")

            if msg_type == "ping":
                await websocket.send_json({"event": "pong"})
                continue

            if msg_type == "pong":
                continue

            if msg_type == "barge_in":
                barge_in_occurred = True
                if tts_task and not tts_task.done():
                    tts_task.cancel()
                continue

            if msg_type in {"inactivity_checkin", "inactivity_prompt"}:
                inactivity_warned = True
                guard.awaiting_closing_response = True
                check_text = _inactivity_checkin_reply(session_lang_code, session_lang_label)
                check_tts_lang = session_lang_code if session_lang_code in {"hi-IN", "gu-IN", "mr-IN"} else "en-IN"
                check_tts = await _synthesize_tts(check_text, check_tts_lang)
                messages.append({"role": "assistant", "content": check_text})
                log_chat_transcript(session_id, "assistant", check_text, session_lang_label)
                await websocket.send_json({
                    "event": "transcript",
                    "role": "assistant",
                    "text": check_text,
                    "language": session_lang_label,
                    "format": check_tts.get("format"),
                    "audio_base64": check_tts.get("audio_base64"),
                    "audio_clips": check_tts.get("audio_clips") or [],
                    "inactivity_stage": 1,
                })
                continue

            if msg_type in {"inactivity_timeout", "inactivity_goodbye"}:
                bye_text = _inactivity_timeout_reply(session_lang_code, session_lang_label)
                bye_tts_lang = session_lang_code if session_lang_code in {"hi-IN", "gu-IN", "mr-IN"} else "en-IN"
                await _send_call_closing(bye_text, "inactivity_timeout", bye_tts_lang, session_lang_label, stage=2)
                continue

            try:
                t_turn_start = time.perf_counter()
                stt_ms = 0.0
                rag_ms = 0.0
                llm_ms = 0.0
                db_ms = 0.0
                tts_ms = 0.0
                turn_outcome = "resolved"
                user_text = ""
                stt_lang = None
                if msg_type == "text":
                    user_text = str(raw.get("text", "")).strip()
                elif msg_type == "audio":
                    audio_b64 = raw.get("audio_base64", "")
                    audio_mime = raw.get("mime_type", "audio/webm")
                    if audio_b64:
                        try:
                            b64_data = audio_b64.split(",", 1)[-1] if "," in audio_b64 else audio_b64
                            raw_bytes = base64.b64decode(b64_data)
                            if raw_bytes:
                                audio_turn_index += 1
                                save_call_recording(session_id, audio_turn_index, raw_bytes, audio_mime)
                        except Exception as rec_exc:
                            print(f"[RECORDING SAVE WARN] {rec_exc}")
                    t_stt = time.perf_counter()
                    user_text, stt_lang = await _transcribe_stt(audio_b64, audio_mime)
                    stt_ms = (time.perf_counter() - t_stt) * 1000.0

                if msg_type == "text" and not user_text:
                    continue

                raw_user_text = normalize_stt_transcript(normalize_spoken_digits(user_text))
                unclear_status, unclear_reply = _handle_unclear_turn(
                    guard, raw_user_text, session_lang_code, session_lang_label
                )
                if unclear_status == "RETRY":
                    if raw_user_text:
                        log_chat_transcript(session_id, "user", redact_sensitive_text(raw_user_text), session_lang_label)
                        await websocket.send_json({"event": "transcript", "role": "user", "text": redact_sensitive_text(raw_user_text)})
                    retry_tts_lang = session_lang_code if session_lang_code in {"hi-IN", "gu-IN", "mr-IN"} else "en-IN"
                    retry_tts = await _synthesize_tts(unclear_reply, retry_tts_lang)
                    messages.append({"role": "assistant", "content": unclear_reply})
                    log_chat_transcript(session_id, "assistant", unclear_reply, session_lang_label)
                    await websocket.send_json({
                        "event": "transcript",
                        "role": "assistant",
                        "text": unclear_reply,
                        "language": session_lang_label,
                        "format": retry_tts.get("format"),
                        "audio_base64": retry_tts.get("audio_base64"),
                        "audio_clips": retry_tts.get("audio_clips") or [],
                    })
                    continue
                if unclear_status == "END_POOR_AUDIO":
                    if raw_user_text:
                        log_chat_transcript(session_id, "user", redact_sensitive_text(raw_user_text), session_lang_label)
                        await websocket.send_json({"event": "transcript", "role": "user", "text": redact_sensitive_text(raw_user_text)})
                    end_tts_lang = session_lang_code if session_lang_code in {"hi-IN", "gu-IN", "mr-IN"} else "en-IN"
                    await _send_call_closing(unclear_reply, "poor_audio_quality", end_tts_lang, session_lang_label)
                    continue

                turn_number += 1
                user_text = raw_user_text
                turn_lang_code, turn_lang_label, session_lang_locked = _resolve_sticky_language(
                    raw_user_text, stt_lang, session_lang_code, session_lang_label, session_lang_locked
                )
                session_lang_code, session_lang_label = turn_lang_code, turn_lang_label
                redacted_user_text = redact_sensitive_text(
                    raw_user_text,
                    mask_standalone_otp=(guard.state in {SessionState.ASK_OTP, SessionState.OTP_SENT}),
                )
                log_chat_transcript(session_id, "user", redacted_user_text, turn_lang_label)
                await websocket.send_json({"event": "transcript", "role": "user", "text": redacted_user_text})
                messages.append({"role": "user", "content": redacted_user_text})

                turn_tools = TOOLS
                use_tools = True
                skip_groq_reply = False
                pending_events: list[dict[str, Any]] = []
                deterministic_fallback: str | None = None
                escalation_gate_handled = False
                append_other_help_closing = False

                # Priority 1: Handle pending Yes/No transfer confirmation before Groq or other gates
                if guard.awaiting_transfer_confirm:
                    tc_handled, tc_reply = _handle_transfer_confirm_turn(
                        guard, user_text, redacted_user_text, turn_lang_code, turn_lang_label, pending_events
                    )
                    if tc_handled:
                        use_tools = False
                        escalation_gate_handled = True
                        skip_groq_reply = True
                        deterministic_fallback = tc_reply

                if (not escalation_gate_handled) and guard.is_goodbye_intent(user_text):
                    inactivity_warned = False
                    guard._audit("USER_GOODBYE", "Caller ended conversation naturally")
                    bye_text = _natural_goodbye_reply(turn_lang_code, turn_lang_label)
                    bye_tts_lang = turn_lang_code if turn_lang_code in {"hi-IN", "gu-IN", "mr-IN"} else "en-IN"
                    await _send_call_closing(bye_text, "user_goodbye", bye_tts_lang, turn_lang_label)
                    continue
                inactivity_warned = False

                lang_directive = {
                    "role": "system",
                    "content": (
                        f"Latest customer turn language: {turn_lang_label} ({turn_lang_code}). "
                        + (
                            "Reply strictly in pure natural English using only Latin script (2-3 short spoken sentences)."
                            if turn_lang_label == "English"
                            else (
                                "Reply strictly in pure natural Gujarati using Gujarati script (2-3 short spoken sentences)."
                                if turn_lang_label == "Gujarati"
                                else (
                                    "Reply strictly in pure natural Marathi using Devanagari script (2-3 short spoken sentences)."
                                    if turn_lang_label == "Marathi"
                                    else (
                                        "Reply strictly in pure Devanagari Hindi using only Devanagari script (2-3 short spoken sentences)."
                                        if turn_lang_label == "Hindi"
                                        else "Reply strictly in pure Romanized Hinglish using only Latin script (NO Devanagari characters or suffixes at all, 2-3 short spoken sentences)."
                                    )
                                )
                            )
                        )
                    ),
                }

                turn_directives: list[dict[str, Any]] = [lang_directive]
                if barge_in_occurred:
                    barge_in_occurred = False
                    turn_directives.append({
                        "role": "system",
                        "content": "The caller just interrupted your previous reply (barge_in). Do NOT say 'As I was saying...' or repeat interrupted text—respond directly to their new utterance.",
                    })
                if not recording_notice_sent:
                    turn_directives.append({
                        "role": "system",
                        "content": (
                            "A brief call-recording security disclosure will be prepended to your reply automatically. "
                            "Keep your own response to 1-2 short spoken sentences max and do not repeat any call-recording notice."
                        ),
                    })

                trouble_phrases = (
                    "समस्या आ रही", "खोलना नहीं आता", "नहीं आता", "नहीं हो रहा", "जुड़ना चाहता",
                    "बात करनी है", "trouble", "problem", "cannot open", "can't open", "not able",
                    "samasya", "nahi aata", "jodna", "baat karni",
                )
                if escalation_gate_handled:
                    pass
                elif guard.state == SessionState.ASK_ESCALATION_REASON:
                    gate_outcome = guard.resolve_escalation_gate(user_text)
                    if gate_outcome == "ESCALATE_CRITICAL":
                        dept = SessionGuard.resolve_transfer_department(user_text)
                        use_tools = False
                        escalation_gate_handled = True
                        skip_groq_reply = True
                        deterministic_fallback = _stage_transfer_confirm(
                            guard, dept, redacted_user_text, turn_lang_label, empathetic=True
                        )
                    elif gate_outcome == "ESCALATE_GENERAL":
                        esc_json = json.loads(_execute_tool(
                            "escalate_to_human",
                            {
                                "department": "General Banking Support",
                                "reason": "Caller declined to share issue twice",
                                "issue_summary": redacted_user_text,
                                "language": turn_lang_label,
                            },
                            guard,
                            pending_events,
                        ))
                        use_tools = False
                        escalation_gate_handled = True
                        deterministic_fallback = (
                            f"Main aapko humare General Banking Support executive se connect kar raha hoon. Ticket {esc_json['ticket']['ticket_id']}."
                            if turn_lang_code == "hi-IN"
                            else f"No problem, I am connecting you to our General Banking Support team right away. Your reference ticket is {esc_json['ticket']['ticket_id']}."
                        )
                        skip_groq_reply = True
                    elif gate_outcome == "REASK_REASON":
                        pending_events.append(_guard_event(guard))
                        use_tools = False
                        escalation_gate_handled = True
                        skip_groq_reply = True
                        deterministic_fallback = _ask_escalation_reason_prompt(turn_lang_code, turn_lang_label, is_reask=True)
                    else:
                        # SELF_SERVICE: guard.state was restored; allow normal KB / account handling below
                        append_other_help_closing = True
                        turn_directives.append({
                            "role": "system",
                            "content": (
                                "The caller stated a self-serviceable query after asking for a human agent. "
                                "Answer or execute it directly without transferring, and end with 'Do you need any other help?' (or matching language equivalent)."
                            ),
                        })
                elif (
                    guard.explicit_human_requested
                    and guard.last_known_issue
                    and guard.state not in {
                        SessionState.ASK_MOBILE, SessionState.ASK_CIF, SessionState.ASK_OTP,
                        SessionState.OTP_SENT, SessionState.SECONDARY_AUTH,
                        SessionState.OFFER_NEW_ACCOUNT, SessionState.AWAITING_CONFIRMATION,
                    }
                    and (
                        SessionGuard.is_direct_human_request(user_text)
                        or any(tp in user_text.lower() for tp in trouble_phrases)
                    )
                ):
                    dept = SessionGuard.resolve_transfer_department(guard.last_known_issue or user_text)
                    use_tools = False
                    escalation_gate_handled = True
                    skip_groq_reply = True
                    deterministic_fallback = _stage_transfer_confirm(
                        guard, dept, guard.last_known_issue or redacted_user_text, turn_lang_label, empathetic=False
                    )
                elif (
                    SessionGuard.is_direct_human_request(user_text)
                    and not SessionGuard.is_frustrated(user_text)
                    and not SessionGuard.is_critical_escalation_issue(user_text)
                ):
                    guard.explicit_human_requested = True
                    guard.start_escalation_reason_gate()
                    pending_events.append(_guard_event(guard))
                    use_tools = False
                    escalation_gate_handled = True
                    skip_groq_reply = True
                    deterministic_fallback = _ask_escalation_reason_prompt(turn_lang_code, turn_lang_label, is_reask=False)

                # Proactive KB retrieval on every turn for product/rate/fee/general inquiries
                if len(user_text) > 3 and guard.state in {SessionState.UNVERIFIED, SessionState.AUTHENTICATED, SessionState.COMMITTED}:
                    t_rag = time.perf_counter()
                    kb_hit = search_kb_files(user_text)
                    rag_ms = (time.perf_counter() - t_rag) * 1000.0
                    if kb_hit.get("results"):
                        formatted_kb = _format_kb_excerpts(kb_hit)
                        turn_directives.append({
                            "role": "system",
                            "content": f"Relevant official AU Bank KB excerpts from data/kb_clean/:\n\n{formatted_kb}",
                        })

                # Strict 3-step verification state machine (ASK_MOBILE -> ASK_CIF -> ASK_OTP -> AUTHENTICATED)
                digits_only = re.sub(r"\D", "", user_text)
                mobile_match = re.search(r"(\d{10})$", digits_only) if len(digits_only) in (10, 12) else re.search(r"(?<!\d)(\d{10})(?!\d)", re.sub(r"[\s\-]", "", user_text))
                cif_match = re.search(r"\b(CIF\s*\d+|\d{4,8})\b", user_text, re.I)
                otp_match = re.search(r"(?<!\d)(\d{6}|\d{4})(?!\d)", re.sub(r"[\s\-]", "", user_text))
                low_user = user_text.lower()
                no_cif_phrases = (
                    "don't know", "dont know", "do not know", "not sure", "forgot",
                    "yaad nahi", "yaad nhi", "pata nahi", "pata nhi", "nahi pata", "nhi pata",
                    "nahi malum", "malum nahi", "bhul gaya", "bhul gayi",
                    "skip", "no cif", "don't have", "dont have",
                    "नहीं पता", "पता नहीं", "याद नहीं", "नहीं मालूम", "मालूम नहीं",
                    "भूल गया", "भूल गई", "मेरे पास नहीं",
                    "ખબર નથી", "યાદ નથી", "નથી ખબર", "છોડો",
                    "माहित नाही", "माहीत नाही", "आठवत नाही", "विसरलो", "विसरले", "नाही माहिती",
                )
                wants_otp_instead = any(p in low_user for p in ("send otp", "via otp", "use otp", "otp instead", "yes", "haan", "han", "ok", "okay", "હા", "હો"))

                if escalation_gate_handled:
                    pass
                elif guard.state == SessionState.UNVERIFIED:
                    if SessionGuard.is_general_product_query(user_text):
                        turn_tools = [t for t in TOOLS if t["function"]["name"] not in {"send_otp", "verify_otp"}]
                        turn_directives.append({
                            "role": "system",
                            "content": (
                                "This is a general product/rate/feature inquiry while UNVERIFIED. "
                                "Answer directly using the official KB excerpts and search_knowledge_base while staying in UNVERIFIED state. "
                                "Do NOT ask for mobile number, CIF, or OTP."
                            ),
                        })
                    elif SessionGuard.is_account_specific_query(user_text) or mobile_match:
                        matched = guard.lookup_mobile(user_text) if mobile_match else None
                        if matched:
                            mob, cif = matched
                            guard.pending_account_query = redact_sensitive_text(user_text)
                            guard.pending_intent = "ACCESS_ONLY" if SessionGuard.is_access_only_request(user_text) else "SPECIFIC_QUERY"
                            guard.record_mobile_match(mob, cif)
                            pending_events.append(_guard_event(guard))
                            use_tools = False
                            deterministic_fallback = (
                                "Kripya apna CIF ID batayein."
                                if turn_lang_code == "hi-IN"
                                else "Thank you. Could you please share your CIF ID?"
                            )
                            turn_directives.append({
                                "role": "system",
                                "content": "Mobile number matched. Session is in ASK_CIF state. Ask ONLY for their CIF ID next. Do NOT mention or send OTP yet, and do NOT call any tools.",
                            })
                        else:
                            guard.start_verification(user_text)
                            if mobile_match:
                                guard.record_mobile_miss()
                            pending_events.append(_guard_event(guard))
                            use_tools = False
                            if mobile_match:
                                deterministic_fallback = _mobile_retry_prompt(turn_lang_code, turn_lang_label)
                                skip_groq_reply = True
                            else:
                                deterministic_fallback = (
                                    "Kripya apna registered 10-digit mobile number batayein."
                                    if turn_lang_code == "hi-IN"
                                    else "Could you please share your registered 10-digit mobile number?"
                                )
                                turn_directives.append({
                                    "role": "system",
                                    "content": "Session is in ASK_MOBILE state. Ask ONLY for the customer's registered 10-digit mobile number. Do NOT mention CIF ID or OTP yet, and do NOT call any tools.",
                                })

                elif guard.state == SessionState.ASK_MOBILE:
                    if SessionGuard.is_general_product_query(user_text):
                        turn_tools = [t for t in TOOLS if t["function"]["name"] not in {"send_otp", "verify_otp"}]
                        turn_directives.append({
                            "role": "system",
                            "content": "Answer this general product question from the official KB without asking for OTP.",
                        })
                    else:
                        matched = guard.lookup_mobile(user_text)
                        if matched:
                            mob, cif = matched
                            guard.record_mobile_match(mob, cif)
                            pending_events.append(_guard_event(guard))
                            use_tools = False
                            deterministic_fallback = (
                                "Dhanyavaad. Kripya apna CIF ID batayein."
                                if turn_lang_code == "hi-IN"
                                else "Thank you. Could you please provide your CIF ID?"
                            )
                            turn_directives.append({
                                "role": "system",
                                "content": "Valid mobile number matched. Session is now in ASK_CIF state. Ask ONLY for their CIF ID next. Do NOT mention or send OTP yet, and do NOT call any tools.",
                            })
                        else:
                            new_state = guard.record_mobile_miss()
                            pending_events.append(_guard_event(guard))
                            use_tools = False
                            skip_groq_reply = True
                            if new_state == SessionState.OFFER_NEW_ACCOUNT:
                                deterministic_fallback = _offer_new_account_prompt(turn_lang_code, turn_lang_label)
                            else:
                                deterministic_fallback = _mobile_retry_prompt(turn_lang_code, turn_lang_label)

                elif guard.state == SessionState.OFFER_NEW_ACCOUNT:
                    use_tools = False
                    skip_groq_reply = True
                    yes_tokens = (
                        "yes", "haan", "ha", "han", "ji", "sure", "ok", "okay", "open",
                        "khulwana", "kholna", "खोलना", "हाँ", "हां", "जी", "હા", "ખોલવું", "हो", "उघडायचे",
                    )
                    no_tokens = (
                        "no", "nope", "nahi", "nhi", "na", "not now", "don't want", "dont want",
                        "नहीं", "नाही", "નહીં", "ના", "ना",
                    )
                    words_set = set(re.findall(r"[a-zA-Z\u0900-\u097F\u0A80-\u0AFF']+", low_user))
                    wants_new = any(tok in words_set or tok in low_user for tok in yes_tokens)
                    declines_new = any(tok in words_set or tok in low_user for tok in no_tokens)
                    if declines_new and not wants_new:
                        guard.reset_to_unverified()
                        pending_events.append(_guard_event(guard))
                        deterministic_fallback = _offer_declined_reply(turn_lang_code, turn_lang_label)
                    elif wants_new:
                        guard.reset_to_unverified()
                        pending_events.append(_guard_event(guard))
                        deterministic_fallback = _new_account_process_reply(turn_lang_code, turn_lang_label)
                    else:
                        deterministic_fallback = _offer_new_account_prompt(turn_lang_code, turn_lang_label)

                elif guard.state == SessionState.ASK_CIF:
                    use_tools = False
                    if guard.authenticate_via_cif(user_text):
                        ctx_data = _load_authenticated_context(guard)
                        full_name = str(ctx_data.get("name") or "Customer").strip()
                        first_name = full_name.split()[0] if full_name else "Customer"
                        access_only = (
                            guard.pending_intent == "ACCESS_ONLY"
                            or not guard.pending_account_query
                            or SessionGuard.is_access_only_request(guard.pending_account_query or "")
                        )
                        if access_only:
                            pending_events.append(_guard_event(guard, []))
                            deterministic_fallback = _post_auth_greeting(first_name, turn_lang_code, turn_lang_label)
                            skip_groq_reply = True
                        else:
                            pending_events.append(_guard_event(guard, ctx_data.get("proactive_advisory_hints", [])))
                            scoped_ctx = _scope_context_to_query(ctx_data, guard.pending_account_query or redacted_user_text)
                            accts = scoped_ctx.get("savings_accounts") or []
                            deterministic_fallback = (
                                f"Thank you for verifying, {first_name}. Your {accts[0].get('type', 'Savings Account')} ending in {accts[0].get('account_masked', '****')} has a balance of ₹{accts[0].get('balance', 0):,.0f}."
                                if accts
                                else _post_auth_greeting(first_name, turn_lang_code, turn_lang_label)
                            )
                            turn_directives.append({
                                "role": "system",
                                "content": (
                                    f"CIF ID matched and customer is now AUTHENTICATED directly (OTP skipped). Do NOT call any tools (no send_otp, no verify_otp). "
                                    f"Original account query: {guard.pending_account_query or redacted_user_text}. "
                                    f"Scoped customer profile: {json.dumps(scoped_ctx, ensure_ascii=False)}. "
                                    "Answer ONLY their original question immediately in 2-3 short spoken sentences using masked numbers, without volunteering unrequested accounts, FDs, loans, or cards."
                                ),
                            })
                    elif any(p in low_user for p in no_cif_phrases) or (wants_otp_instead and not cif_match):
                        otp_code = _generate_otp_for_cif(guard.cif_id)
                        guard.send_otp(guard.cif_id or "", otp_code=otp_code)
                        pending_events.append(_guard_event(guard))
                        if turn_lang_code == "gu-IN":
                            deterministic_fallback = "કોઈ વાંધો નહીં, ઓળખ ચકાસવા માટે હું તમારા રજિસ્ટર્ડ મોબાઇલ નંબર પર 6-અંકનો OTP મોકલી રહ્યો છું. કૃપા કરીને OTP જણાવો."
                        elif turn_lang_code == "mr-IN":
                            deterministic_fallback = "काही हरकत नाही, ओळख पडताळण्यासाठी मी तुमच्या नोंदणीकृत मोबाइल नंबरवर 6-अंकी OTP पाठवत आहे. कृपया OTP सांगा."
                        elif turn_lang_label == "Hindi":
                            deterministic_fallback = "कोई बात नहीं, पहचान सत्यापित करने के लिए मैं आपके पंजीकृत मोबाइल नंबर पर एक ओटीपी भेज रहा हूँ। कृपया 6 अंकों का ओटीपी बताइए।"
                        elif turn_lang_label == "Hinglish":
                            deterministic_fallback = "Koi baat nahi, main aapke registered mobile number par verification ke liye ek OTP bhej raha hoon. Kripya 6-digit OTP batayein."
                        else:
                            deterministic_fallback = "No problem, I am sending an OTP to your registered mobile number to verify your identity. Please share the 6-digit OTP."
                        skip_groq_reply = True
                    elif cif_match:
                        deterministic_fallback = (
                            "Yeh CIF ID humare record se match nahi ho rahi hai. Kya main aapke registered mobile number par OTP bhej kar verify kar doon?"
                            if turn_lang_code == "hi-IN"
                            else "That CIF ID doesn't match our records. Would you like me to send a 6-digit OTP to your registered mobile number instead?"
                        )
                        turn_directives.append({
                            "role": "system",
                            "content": (
                                "The CIF ID entered does not match our records for that mobile number. Do NOT call any tools. "
                                "Tell the customer it doesn't match and offer to verify via a 6-digit OTP on their registered mobile number instead."
                            ),
                        })
                    else:
                        deterministic_fallback = (
                            "Kripya apna CIF ID batayein, ya agar yaad nahi hai toh main aapke registered mobile number par OTP bhej sakta hoon."
                            if turn_lang_code == "hi-IN"
                            else "Could you please share your CIF ID, or let me know if you would like me to verify via OTP on your registered mobile number?"
                        )
                        turn_directives.append({
                            "role": "system",
                            "content": (
                                "Session is in ASK_CIF state. Do NOT call any tools. Ask for their CIF ID, or let them know you can send an OTP to their registered mobile number if they don't remember it."
                            ),
                        })

                elif guard.state in {SessionState.ASK_OTP, SessionState.OTP_SENT}:
                    otp_unavailable_phrases = (
                        "not getting otp", "not receiving otp", "otp not received", "didn't get otp",
                        "no otp", "otp unavailable", "another way", "dob", "date of birth", "email",
                        "otp nahi aaya", "otp nahi mil",
                    )
                    if any(p in low_user for p in otp_unavailable_phrases) or guard.otp_locked_out:
                        guard.start_secondary_auth()
                        pending_events.append(_guard_event(guard))
                        use_tools = False
                        deterministic_fallback = (
                            "Koi baat nahi, verification ke liye apni Date of Birth ya registered email address batayein, ya main aapko human specialist se connect kar sakta hoon."
                            if turn_lang_code == "hi-IN"
                            else "No problem. Please share your registered Date of Birth or Email address for secondary verification, or let me know if you'd like to speak to a specialist."
                        )
                        turn_directives.append({
                            "role": "system",
                            "content": (
                                "Session moved to SECONDARY_AUTH because OTP is unavailable or locked. Do NOT call any tools. "
                                "Ask for their Date of Birth or registered email address to verify, or offer to connect to a human specialist."
                            ),
                        })
                    elif otp_match:
                        now_ts = time.time()
                        otp_attempt_timestamps = [t for t in otp_attempt_timestamps if now_ts - t <= 60.0]
                        if len(otp_attempt_timestamps) >= 5:
                            guard.start_secondary_auth()
                            pending_events.append(_guard_event(guard))
                            use_tools = False
                            deterministic_fallback = (
                                "Bahut zyada OTP attempts ho gaye hain. Kripya apni Date of Birth ya registered email batayein."
                                if turn_lang_code == "hi-IN"
                                else "Too many OTP verification attempts. Please share your registered Date of Birth or Email to verify instead."
                            )
                            turn_directives.append({
                                "role": "system",
                                "content": "OTP rate limit reached; moved to SECONDARY_AUTH. Ask for Date of Birth or Email without calling tools.",
                            })
                        else:
                            otp_attempt_timestamps.append(now_ts)
                            guard.verify_otp(raw_user_text)
                            if guard.state == SessionState.AUTHENTICATED:
                                ctx_data = _load_authenticated_context(guard)
                                use_tools = False
                                full_name = str(ctx_data.get("name") or "Customer").strip()
                                first_name = full_name.split()[0] if full_name else "Customer"
                                access_only = (
                                    guard.pending_intent == "ACCESS_ONLY"
                                    or SessionGuard.is_access_only_request(guard.pending_account_query or "")
                                )
                                if access_only:
                                    pending_events.append(_guard_event(guard, []))
                                    deterministic_fallback = _post_auth_greeting(first_name, turn_lang_code, turn_lang_label)
                                    if turn_lang_code in {"en-IN", "hi-IN"}:
                                        skip_groq_reply = True
                                    else:
                                        turn_directives.append({
                                            "role": "system",
                                            "content": (
                                                f"OTP is ALREADY verified. Customer '{first_name}' only asked to access/verify their account. "
                                                f"Do NOT call any tools and NEVER mention balances, FDs, loans, transactions, or cards unprompted. "
                                                f"Greet them warmly by first name only and ask how you can help today (1-2 sentences in {turn_lang_label})."
                                            ),
                                        })
                                else:
                                    pending_events.append(_guard_event(guard, ctx_data.get("proactive_advisory_hints", [])))
                                    scoped_ctx = _scope_context_to_query(ctx_data, guard.pending_account_query or redacted_user_text)
                                    accts = scoped_ctx.get("savings_accounts") or []
                                    acct_summary = (
                                        f"Thank you for verifying, {first_name}. Your {accts[0].get('type', 'Savings Account')} ending in {accts[0].get('account_masked', '****')} has a balance of ₹{accts[0].get('balance', 0):,.0f}."
                                        if accts
                                        else _post_auth_greeting(first_name, turn_lang_code, turn_lang_label)
                                    )
                                    deterministic_fallback = acct_summary
                                    turn_directives.append({
                                        "role": "system",
                                        "content": (
                                            f"OTP is ALREADY verified in Python. Customer is now AUTHENTICATED. Do NOT call any tools (no verify_otp, no get_account_balance). "
                                            f"Original account query: {guard.pending_account_query or redacted_user_text}. "
                                            f"Scoped customer profile: {json.dumps(scoped_ctx, ensure_ascii=False)}. "
                                            "Answer ONLY their original question immediately in 2-3 short spoken sentences using masked numbers, without volunteering unrequested accounts, FDs, loans, or cards."
                                        ),
                                    })
                            elif guard.last_otp_status == "LOCKED_OUT":
                                guard.start_secondary_auth()
                                pending_events.append(_guard_event(guard))
                                use_tools = False
                                deterministic_fallback = (
                                    "3 galat OTP attempts ke baad OTP lock ho gaya hai. Kripya apni Date of Birth ya registered email batayein."
                                    if turn_lang_code == "hi-IN"
                                    else "Maximum OTP attempts reached. Please share your Date of Birth or registered email to verify, or ask for a human specialist."
                                )
                                turn_directives.append({
                                    "role": "system",
                                    "content": "OTP locked after 3 failed attempts; moved to SECONDARY_AUTH. Ask for DOB or email or offer human escalation.",
                                })
                            elif guard.last_otp_status == "EXPIRED":
                                use_tools = False
                                deterministic_fallback = (
                                    "Yeh OTP expire ho gaya hai. Kripya naya OTP mangwayein ya apni Date of Birth batayein."
                                    if turn_lang_code == "hi-IN"
                                    else "That OTP has expired after 3 minutes. Would you like a new OTP or secondary verification via Date of Birth?"
                                )
                                turn_directives.append({
                                    "role": "system",
                                    "content": "OTP expired. Offer a fresh OTP or secondary verification via DOB/email.",
                                })
                            else:
                                use_tools = False
                                deterministic_fallback = (
                                    "Maaf kijiye, yeh OTP galat hai. Kripya sahi 6-digit OTP dubara batayein."
                                    if turn_lang_code == "hi-IN"
                                    else "Invalid OTP, please try again with the 6-digit OTP sent to your registered mobile number."
                                )
                                turn_directives.append({
                                    "role": "system",
                                    "content": "The OTP entered is invalid. Do NOT call any tools. Politely say 'Invalid OTP, please try again.' and ask for the 6-digit OTP.",
                                })
                    else:
                        use_tools = False
                        deterministic_fallback = (
                            "Kripya apne registered mobile number par bheja gaya 6-digit OTP batayein."
                            if turn_lang_code == "hi-IN"
                            else "Please share the 6-digit OTP sent to your registered mobile number."
                        )
                        turn_directives.append({
                            "role": "system",
                            "content": "Session is in ASK_OTP state. Do NOT call any tools. Politely ask the customer to share the 6-digit OTP sent to their registered mobile number.",
                        })

                elif guard.state == SessionState.SECONDARY_AUTH:
                    if SessionGuard.is_frustrated(user_text):
                        dept = SessionGuard.route_escalation_department(user_text)
                        res_esc = json.loads(_execute_tool("escalate_to_human", {"department": dept, "reason": "Escalated during secondary verification"}, guard, pending_events))
                        use_tools = False
                        deterministic_fallback = f"I am connecting you to our {dept} specialist right away. Ticket reference {res_esc['ticket']['ticket_id']}."
                        turn_directives.append({"role": "system", "content": f"Escalated to {dept}. Inform the user concisely without calling tools."})
                    elif guard.verify_secondary_auth(user_text):
                        ctx_data = _load_authenticated_context(guard)
                        full_name = str(ctx_data.get("name") or "Customer").strip()
                        first_name = full_name.split()[0] if full_name else "Customer"
                        access_only = (
                            guard.pending_intent == "ACCESS_ONLY"
                            or SessionGuard.is_access_only_request(guard.pending_account_query or "")
                        )
                        if access_only:
                            pending_events.append(_guard_event(guard, []))
                            use_tools = False
                            deterministic_fallback = _post_auth_greeting(first_name, turn_lang_code, turn_lang_label)
                            if turn_lang_code in {"en-IN", "hi-IN"}:
                                skip_groq_reply = True
                            else:
                                turn_directives.append({
                                    "role": "system",
                                    "content": (
                                        f"Secondary verification succeeded. Customer '{first_name}' only asked to access/verify their account. "
                                        "Greet them warmly by first name only and ask how you can help, with NO balance/FD/loan/card dump."
                                    ),
                                })
                        else:
                            pending_events.append(_guard_event(guard, ctx_data.get("proactive_advisory_hints", [])))
                            scoped_ctx = _scope_context_to_query(ctx_data, guard.pending_account_query or user_text)
                            turn_tools = [t for t in TOOLS if t["function"]["name"] not in {"send_otp", "verify_otp"}]
                            turn_directives.append({
                                "role": "system",
                                "content": (
                                    f"Secondary verification succeeded! Customer is now AUTHENTICATED. Original query: {guard.pending_account_query or user_text}. "
                                    f"Scoped customer profile: {json.dumps(scoped_ctx, ensure_ascii=False)}. "
                                    "Answer ONLY their original account question concisely using masked account/card numbers."
                                ),
                            })
                    else:
                        use_tools = False
                        deterministic_fallback = (
                            "Maaf kijiye, yeh Date of Birth ya email match nahi hua. Kripya dubara check karein ya main aapko human agent se connect kar doon?"
                            if turn_lang_code == "hi-IN"
                            else "That Date of Birth or email did not match our records. Please try again, or let me know if I should connect you to a specialist."
                        )
                        turn_directives.append({
                            "role": "system",
                            "content": "Secondary verification failed. Ask for DOB or email again, or offer human escalation. Do NOT call tools.",
                        })

                # Multi-turn guardrails: credential protection, frustration escalation, entity carry-over, and disambiguation
                if SessionGuard.is_credential_disclosure_request(user_text) and not (
                    guard.state in {SessionState.ASK_OTP, SessionState.OTP_SENT} and otp_match
                ):
                    guard._audit("CREDENTIAL_REFUSAL", "Blocked credential disclosure request")
                    use_tools = False
                    skip_groq_reply = True
                    deterministic_fallback = _credential_refusal_reply(turn_lang_code, turn_lang_label)
                elif (not escalation_gate_handled) and SessionGuard.is_critical_escalation_issue(user_text) and guard.state not in {
                    SessionState.ASK_MOBILE, SessionState.ASK_CIF, SessionState.SECONDARY_AUTH, SessionState.ASK_ESCALATION_REASON
                }:
                    dept = SessionGuard.resolve_transfer_department(user_text)
                    use_tools = False
                    skip_groq_reply = True
                    deterministic_fallback = _stage_transfer_confirm(
                        guard, dept, redacted_user_text, turn_lang_label, empathetic=True
                    )
                elif (not escalation_gate_handled) and SessionGuard.is_frustrated(user_text) and guard.state not in {
                    SessionState.ASK_MOBILE, SessionState.ASK_CIF, SessionState.SECONDARY_AUTH, SessionState.ASK_ESCALATION_REASON
                }:
                    dept = SessionGuard.resolve_transfer_department(user_text)
                    esc_json = json.loads(_execute_tool("escalate_to_human", {"department": dept, "reason": "Customer expressed frustration", "issue_summary": redacted_user_text, "language": turn_lang_label}, guard, pending_events))
                    use_tools = False
                    deterministic_fallback = (
                        f"Maaf kijiye, main aapko turant humare {dept} specialist se connect kar raha hoon."
                        if turn_lang_code == "hi-IN"
                        else f"I understand, I am connecting you to our {dept} specialist right away. Reference {esc_json['ticket']['ticket_id']}."
                    )
                    turn_directives.append({
                        "role": "system",
                        "content": f"Instant escalation triggered to {dept} (ticket {esc_json['ticket']['ticket_id']}). Apologize briefly and confirm handoff without calling tools.",
                    })
                elif guard.can_lookup_personal_data():
                    turn_tools = [t for t in turn_tools if t["function"]["name"] not in {"send_otp", "verify_otp"}]
                    turn_directives.append({
                        "role": "system",
                        "content": (
                            "Customer is ALREADY AUTHENTICATED. NEVER ask for mobile number, CIF ID, or OTP again "
                            "for any query or service action in this session. Keep explicit verbal confirmation before destructive actions like blocking a card."
                        ),
                    })
                    active_ent = guard.update_entity_context(user_text)
                    resolved_ent = resolve_customer_entity(guard.cif_id or "", user_text, "all", db_path=DB_PATH)
                    if resolved_ent:
                        turn_directives.append({
                            "role": "system",
                            "content": f"Fuzzy-resolved customer entity: {json.dumps(resolved_ent, ensure_ascii=False)}",
                        })
                    elif active_ent:
                        turn_directives.append({
                            "role": "system",
                            "content": f"Active multi-turn entity context (use for follow-up pronouns like 'it'/'woh' or corrections): {json.dumps(active_ent)}",
                        })
                    cust_row = safe_fetch_customer(guard.cif_id or "", DB_PATH)
                    if cust_row:
                        disambig = guard.check_disambiguation(user_text, cust_row)
                        if disambig == "SAVINGS_DISAMBIGUATION":
                            turn_directives.append({
                                "role": "system",
                                "content": "Customer has multiple savings accounts and did not specify which one. Ask which account they want to check (e.g., AU Royale vs AU Salary account) before reading a single balance.",
                            })
                        elif disambig == "CARD_DISAMBIGUATION":
                            turn_directives.append({
                                "role": "system",
                                "content": "Customer has multiple cards (Debit and Credit) and did not specify which card. Ask which card (by type or last 4 digits) they mean before staging any block.",
                            })

                groq_key = os.getenv("GROQ_API_KEY", "").strip()

                if skip_groq_reply and deterministic_fallback:
                    reply_text = deterministic_fallback
                    guard.reset_tech_errors()
                elif not groq_key:
                    turn_outcome = "error"
                    reply_text = _technical_error_fallback(guard, turn_lang_code, turn_lang_label)
                else:
                    t_llm_start = time.perf_counter()
                    try:
                        client = Groq(api_key=groq_key)
                        if use_tools:
                            resp = await asyncio.to_thread(
                                client.chat.completions.create,
                                model=GROQ_MODEL,
                                messages=messages + turn_directives,
                                tools=turn_tools,
                                tool_choice="auto",
                            )
                        else:
                            resp = await asyncio.to_thread(
                                client.chat.completions.create,
                                model=GROQ_MODEL,
                                messages=messages + turn_directives,
                            )
                        choice = resp.choices[0].message
                        if choice.tool_calls:
                            messages.append(choice.model_dump(exclude_none=True))
                            for tc in choice.tool_calls:
                                fn_args = json.loads(tc.function.arguments or "{}")
                                t_db = time.perf_counter()
                                try:
                                    result = _execute_tool(tc.function.name, fn_args, guard, pending_events)
                                except PermissionError as exc:
                                    result = json.dumps({"error": str(exc)})
                                db_ms += (time.perf_counter() - t_db) * 1000.0
                                messages.append({
                                    "role": "tool",
                                    "tool_call_id": tc.id,
                                    "content": result,
                                })
                            follow_up = await asyncio.to_thread(
                                client.chat.completions.create,
                                model=GROQ_MODEL,
                                messages=messages + turn_directives + [{"role": "system", "content": "Summarize the tool results directly in 2-3 short spoken sentences without calling any tools."}],
                            )
                            reply_text = follow_up.choices[0].message.content or ""
                        else:
                            reply_text = choice.content or ""
                        if reply_text:
                            guard.reset_tech_errors()
                    except Exception as exc:
                        print(f"[GROQ/CALL ERROR] {exc}")
                        guard._audit("ERROR", str(exc)[:200])
                        err_str = str(exc)
                        if "tool_use_failed" in err_str or "output_parse_failed" in err_str:
                            try:
                                retry_resp = await asyncio.to_thread(
                                    client.chat.completions.create,
                                    model=GROQ_MODEL,
                                    messages=messages + turn_directives + [{"role": "system", "content": "Respond ONLY in plain spoken text (2-3 sentences). Do NOT output any tool call."}],
                                )
                                reply_text = retry_resp.choices[0].message.content or ""
                                if reply_text:
                                    guard.reset_tech_errors()
                            except Exception:
                                reply_text = deterministic_fallback or ""
                        else:
                            reply_text = deterministic_fallback or ""
                        if not reply_text:
                            turn_outcome = "error"
                            reply_text = _technical_error_fallback(guard, turn_lang_code, turn_lang_label)
                    llm_ms = max(0.0, (time.perf_counter() - t_llm_start) * 1000.0 - db_ms)

                reply_text = _enforce_consistent_script(_clean_for_tts(reply_text), turn_lang_label)
                dup_closing_markers = (
                    "और कोई मदद चाहिए", "और कोई सहायता चाहिए", "कोई और सहायता चाहिए",
                    "anything else i can help", "need any other help", "other help", "aur help",
                    "બીજી કોઈ મદદ", "આણખી काही मदत", "आणखी काही मदत",
                )
                if append_other_help_closing and not any(m in reply_text.lower() for m in dup_closing_markers):
                    reply_text = f"{reply_text} {_need_other_help_suffix(turn_lang_code, turn_lang_label)}".strip()

                # If Groq itself offered a yes/no transfer while explicit_human_requested is active (and not in auth/OFFER_NEW_ACCOUNT/card-confirm), capture it
                if (
                    guard.explicit_human_requested
                    and not guard.awaiting_transfer_confirm
                    and guard.state not in {
                        SessionState.ASK_MOBILE, SessionState.ASK_CIF, SessionState.ASK_OTP,
                        SessionState.OTP_SENT, SessionState.SECONDARY_AUTH,
                        SessionState.OFFER_NEW_ACCOUNT, SessionState.AWAITING_CONFIRMATION,
                    }
                    and any(k in reply_text.lower() for k in ("जोड़ दूँ", "connect you", "transfer you"))
                    and any(k in reply_text.lower() for k in ("हाँ या नहीं", "yes or no"))
                ):
                    guard.awaiting_transfer_confirm = True
                    guard.pending_transfer_department = SessionGuard.resolve_transfer_department(guard.last_known_issue or user_text)
                    guard.pending_transfer_reason = guard.last_known_issue or redacted_user_text
                if not recording_notice_sent:
                    if turn_lang_label == "English":
                        recording_notice = "Please note that this call is being recorded for security purposes."
                    elif turn_lang_label == "Gujarati":
                        recording_notice = "કૃપા કરીને નોંધ લો, સુરક્ષા માટે આ કૉલ રેકોર્ડ કરવામાં આવી રહ્યો છે."
                    elif turn_lang_label == "Marathi":
                        recording_notice = "कृपया लक्षात घ्या, सुरक्षेसाठी हा कॉल रेकॉर्ड केला जात आहे."
                    elif turn_lang_label == "Hindi":
                        recording_notice = "कृपया ध्यान दें, सुरक्षा के उद्देश्य से यह कॉल रिकॉर्ड की जा रही है।"
                    else:
                        recording_notice = "Kripya dhyan dein, suraksha ke uddeshya se yeh call record ki ja rahi hai."
                    reply_text = f"{recording_notice} {reply_text}".strip()
                    recording_notice_sent = True

                reply_text = redact_sensitive_text(reply_text)
                guard.awaiting_closing_response = SessionGuard.has_closing_check_prompt(reply_text)
                messages.append({"role": "assistant", "content": reply_text})
                log_chat_transcript(session_id, "assistant", reply_text, turn_lang_label)
                upsert_call_session(session_id=session_id, guard_state=guard.state.value, cif_id=guard.cif_id, language=turn_lang_label)

                reply_lang_code, _ = _detect_language(reply_text)
                if turn_lang_code in {"gu-IN", "mr-IN", "hi-IN"}:
                    tts_lang = turn_lang_code
                elif reply_lang_code in {"gu-IN", "mr-IN", "hi-IN"}:
                    tts_lang = reply_lang_code
                else:
                    tts_lang = "en-IN"
                t_tts = time.perf_counter()
                tts_payload = await _synthesize_tts(reply_text, tts_lang)
                tts_ms = (time.perf_counter() - t_tts) * 1000.0
                ttfr_ms = (time.perf_counter() - t_turn_start) * 1000.0

                for evt in pending_events:
                    await websocket.send_json(evt)

                total_turn_ms = (time.perf_counter() - t_turn_start) * 1000.0
                if any(e.get("event") in {"escalation", "escalation_handoff"} for e in pending_events):
                    turn_outcome = "escalated"
                elif guard.last_otp_status in {"INVALID", "EXPIRED", "LOCKED_OUT"} or guard.state == SessionState.SECONDARY_AUTH:
                    turn_outcome = "auth_friction"
                elif guard.state == SessionState.AWAITING_CONFIRMATION or "which " in reply_text.lower() or "कौन सा" in reply_text:
                    turn_outcome = "clarification_needed"

                turn_intent = "general_kb" if SessionGuard.is_general_product_query(user_text) else (
                    guard.active_entity["type"].lower() if guard.active_entity else "account_or_auth"
                )
                unresolved_flag = 1 if turn_outcome in {"auth_friction", "escalated", "error"} else 0
                log_turn_metric(
                    session_id=session_id,
                    turn_number=turn_number,
                    language=turn_lang_label,
                    intent=turn_intent,
                    auth_state=guard.state.value,
                    stt_ms=stt_ms,
                    rag_ms=rag_ms,
                    llm_ms=llm_ms,
                    db_ms=db_ms,
                    tts_ms=tts_ms,
                    ttfr_ms=ttfr_ms,
                    total_turn_ms=total_turn_ms,
                    outcome=turn_outcome,
                    unresolved_flag=unresolved_flag,
                )

                _sync_session_cache()
                await websocket.send_json({
                    "event": "transcript",
                    "role": "assistant",
                    "text": reply_text,
                    "language": turn_lang_label,
                    "format": tts_payload.get("format"),
                    "audio_base64": tts_payload.get("audio_base64"),
                    "audio_clips": tts_payload.get("audio_clips") or [],
                    "latency": {
                        "stt_ms": round(stt_ms, 2),
                        "rag_ms": round(rag_ms, 2),
                        "llm_ms": round(llm_ms, 2),
                        "db_ms": round(db_ms, 2),
                        "tts_ms": round(tts_ms, 2),
                        "ttfr_ms": round(ttfr_ms, 2),
                        "total_turn_ms": round(total_turn_ms, 2),
                    },
                })

            except WebSocketDisconnect:
                raise
            except Exception as turn_exc:
                print(f"[TURN ERROR] {turn_exc}\n{traceback.format_exc()}")
                guard._audit("TURN_ERROR", str(turn_exc)[:200])
                err_reply = (
                    "Maaf kijiye, kya aap apna sawal dubara bol sakte hain?"
                    if session_lang_code == "hi-IN"
                    else "I'm sorry, could you please repeat that?"
                )
                await websocket.send_json({"event": "transcript", "role": "assistant", "text": err_reply})

    except WebSocketDisconnect:
        if tts_task and not tts_task.done():
            tts_task.cancel()
        _sync_session_cache()
        upsert_call_session(session_id=session_id, guard_state=guard.state.value, cif_id=guard.cif_id, ended=False)
