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
from groq import AsyncGroq, Groq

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
    _coerce_bool,
    compute_is_senior,
    extract_fd_account_ref,
    extract_fd_amount,
    extract_fd_tenure,
    format_balance_fd_readback,
    format_fd_otp_message,
    format_fd_schemes_reply,
    format_loan_rates_reply,
    get_fd_rate,
    get_loan_rates,
    is_account_freeze_request,
    is_fd_cancel_intent,
    is_fd_scheme_question,
    is_loan_rate_query,
    is_new_fd_booking_intent,
    is_simple_balance_or_fd_query,
    load_kb_index,
    mask_number,
    normalize_cif_id,
    normalize_spoken_digits,
    parse_fd_tenure_to_days,
    resolve_account_freeze_turn,
    resolve_fd_booking_turn,
    parse_indian_amount,
    redact_sensitive_text,
    resolve_customer_entity,
    strip_credential_fields,
)

load_dotenv(Path(__file__).resolve().parent / ".env")

GROQ_MODEL = "openai/gpt-oss-120b"
_ENV_FALLBACK_MODEL = os.getenv("GROQ_FALLBACK_MODEL", "").strip()
# Note: llama-3.3-70b-versatile returns 404 model_not_found on this org key; live-verified tool-calling fallbacks follow
GROQ_FALLBACK_MODELS: list[str] = [
    m for m in ([_ENV_FALLBACK_MODEL] if _ENV_FALLBACK_MODEL else []) + ["qwen/qwen3.8-27b", "openai/gpt-oss-20b"]
    if m and m != GROQ_MODEL
]
VALID_DEPARTMENTS = {
    "Fraud & Dispute Desk",
    "Card Operations",
    "Loan Servicing",
    "Branch / Account Onboarding",
    "General Banking Support",
}

HINGLISH_KEYWORDS = {
    "haan", "nahi", "mera", "meri", "mere", "khata", "paisa", "paise",
    "batao", "btao", "bataiye", "karo", "kijiye", "bhai", "ji", "sawa",
    "kya", "hai", "hain", "namaste", "aap", "mujhe", "chahiye",
    "kitna", "kitni", "kaise", "karna", "band", "chalu", "maaf", "theek",
    "accha", "rupaye", "bol", "bolo", "boliye", "baat", "hoon", "hum",
}

SYSTEM_PROMPT = """You are Sankalp, AU Small Finance Bank's concise phone banking assistant.
- Style: Reply in 2-3 short spoken sentences, plain prose only (no markdown, bullets, brackets, slashes, or emojis). When >3 KB options match, share top 2-3 and ask one narrowing question. On barge_in, never say "As I was saying...".
- Grounding & Compliance:
  - Always match exact balance slab/tenure bracket from retrieved tables (e.g., ₹50,000 earns 2.50% p.a., not 6.75%; 1-year FD = 365 days -> 6.35% regular / 6.85% senior; 6 months = 182 days -> 5.25% regular / 5.75% senior; 30 months = 912 days -> 7.10% regular / 7.60% senior; note adjacent jump bracket at boundaries).
  - Never mix rules across account variants (regular AU Royale = ₹1,00,000 Urban/Core AMB, not Royale CS zero balance; don't bleed Vikaas waiver onto other accounts).
  - NEVER say "about", "around", or "approximately" on published rates, fees, slabs, or AMB—state exact figures.
  - Surface [DISCONTINUED] notes (AU Women onboarding discontinued; Senior MediBuddy discontinued from 1 July 2026) and KB conflicts (AU Vikaas credit limit ₹1L vs ₹5L). Include AMFI disclaimer (ARN-124591, market risks) for Mutual Funds and IRDAI disclaimer (IRDAI never sells policies) for suspicious insurance calls.
- Data Minimisation & Auth:
  - Always say "CIF ID" or "CIF number", NEVER "CIF identification number".
  - After auth on access-only requests, greet by first name only—never dump balances/FDs/loans/cards unprompted. Answer only what was asked.
  - For AUTHENTICATED customers, use DB-derived age & is_senior automatically—never ask if they are a senior citizen.
  - NO REPEATED LOGIN OTP: Once AUTHENTICATED for a session, NEVER ask for mobile number, CIF ID, or login OTP again.
  - For public KB queries while UNVERIFIED, answer directly from KB without asking for mobile/CIF/OTP.
  - For account actions (`freeze_account`, `unblock_account`, `unblock_card`, `replace_card`, `update_card_controls`, `book_fixed_deposit`, `renew_fixed_deposit`, `close_fixed_deposit`, `transfer_funds`, `stop_cheque`, `request_cheque_book`), call the initiate tool first to validate status/balance/eligibility and stage a 6-digit Transaction OTP; then call `confirm_transaction_otp` once OTP is given.
  - For new FD booking (`book_fixed_deposit`), NEVER assume default amount (₹50,000), tenure (365 days), or debit account. Collect amount, tenure (minimum 6 months / 182 days), and debit account explicitly first; preserve `pending_fd` across intermediate scheme/rate questions; in Hindi always use feminine grammar "कितनी रकम".
  - Never confuse CIF ID 9999 with Debit Card 9999. Route self-service account freeze requests to `freeze_account`, not human onboarding handoff.
  - Always confirm temporary vs. permanent card block via `block_card` (confirmed=False first, then confirmed=True on Yes/Haan); abort on hesitation.
- Credential Protection (Non-Bypassable):
  - Even when AUTHENTICATED, NEVER disclose, hint at, or confirm any password, PIN, MPIN, TPIN, CVV, or OTP. Refuse politely and guide to AU 0101 App, NetBanking, or branch.
- Escalation: Ask the caller's issue first (ASK_ESCALATION_REASON) on bare human-agent requests. Escalate via `escalate_to_human` only for real disputes, fraud, EMI bounce/waiver, restructuring, chargeback, card replacement, >= ₹100 Cr, live locker/gold pledge/underwriting/NRI-HNI advisory, legal/deceased/KYC freeze, complaints, or repeated refusals.
- Language: Reply strictly in the language AND script of the caller's latest message (or locked language) with no mixed Devanagari/Romanized Hindi. Understand Indian numbers ('sawa lakh'=1,25,000, 'dedh lakh'=1,50,000, 'dhai lakh'=2,50,000). Never mention tool names, JSON, or system errors.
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
            "name": "get_fd_rate",
            "description": "Deterministic lookup of AU Bank Domestic Retail Fixed Deposit (< 3 Cr) interest rate for an exact tenure in days (e.g. 12 months=365 days, 12 months 1 day=366 days, 30 months=912 days, 36 months=1095 days).",
            "parameters": {
                "type": "object",
                "properties": {
                    "tenure_days": {"type": "integer", "description": "FD tenure converted to exact days (e.g. 365 for 12 months, 912 for 30 months, 1095 for 36 months)"},
                    "is_senior": {"type": "boolean", "description": "True for Senior Citizen rates, False for Regular rates"},
                },
                "required": ["tenure_days"],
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
            "name": "freeze_account",
            "description": "Initiate freezing an account; requires Transaction OTP confirmation.",
            "parameters": {
                "type": "object",
                "properties": {
                    "account_no": {"type": "string", "description": "Account number or last 4 digits"},
                    "reason": {"type": "string", "description": "Reason for freezing"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "unblock_account",
            "description": "Validate eligibility (blocked_until / self_unblock_allowed) and initiate account unblock with Transaction OTP.",
            "parameters": {
                "type": "object",
                "properties": {
                    "account_no": {"type": "string", "description": "Account number or last 4 digits"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "unblock_card",
            "description": "Validate eligibility (rejects PERMANENTLY_BLOCKED, future blocked_until, or FROZEN linked account) and initiate card unblock with Transaction OTP.",
            "parameters": {
                "type": "object",
                "properties": {
                    "card_last4": {"type": "string", "description": "Card last 4 digits"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "replace_card",
            "description": "Initiate replacement for a blocked/damaged card with fee deduction via Transaction OTP.",
            "parameters": {
                "type": "object",
                "properties": {
                    "card_last4": {"type": "string"},
                    "account_no": {"type": "string"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "update_card_controls",
            "description": "Validate card/account status (blocks if card blocked or account FROZEN) and stage channel/daily_limit update with Transaction OTP.",
            "parameters": {
                "type": "object",
                "properties": {
                    "card_last4": {"type": "string"},
                    "channel": {"type": "string", "enum": ["domestic_online", "international_online", "pos", "contactless", "atm"]},
                    "enabled": {"type": "boolean"},
                    "daily_limit": {"type": "number"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "book_fixed_deposit",
            "description": (
                "Draft or book a new Fixed Deposit via conversational slot-filling with NO default amount, tenure, or account. "
                "Pass ONLY slots explicitly stated by the caller (amount, tenure_days, account_no); partial values persist in pending_fd "
                "and Transaction OTP is staged only after amount (>= Rs 1000), tenure (>= 182 days / 6 months), and ACTIVE source account "
                "with sufficient balance are all confirmed."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "account_no": {"type": "string", "description": "Explicitly chosen debit account number or last 4 digits (omit if not chosen yet)"},
                    "amount": {"type": "number", "description": "Explicitly stated deposit amount in INR (omit if not stated yet; NEVER default to 50000)"},
                    "tenure_days": {"type": "integer", "description": "Explicitly stated tenure in exact days, minimum 182 days / 6 months (omit if not stated yet; NEVER default to 365)"},
                    "is_senior": {"type": "boolean"},
                    "auto_renew": {"type": "boolean"},
                },
                "required": [],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "renew_fixed_deposit",
            "description": "Renew an existing Fixed Deposit using get_fd_rate(), validate ACTIVE account, and stage Transaction OTP.",
            "parameters": {
                "type": "object",
                "properties": {
                    "fd_id": {"type": "string"},
                    "tenure_days": {"type": "integer"},
                    "is_senior": {"type": "boolean"},
                    "additional_amount": {"type": "number"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "close_fixed_deposit",
            "description": "Initiate premature or maturity closure of a Fixed Deposit with Transaction OTP.",
            "parameters": {
                "type": "object",
                "properties": {
                    "fd_id": {"type": "string"},
                    "credit_account_no": {"type": "string"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "transfer_funds",
            "description": "Validate ACTIVE status, daily limit, and balance >= amount + fee, then stage fund transfer with Transaction OTP.",
            "parameters": {
                "type": "object",
                "properties": {
                    "from_account_no": {"type": "string"},
                    "to_account_no": {"type": "string"},
                    "amount": {"type": "number"},
                    "mode": {"type": "string", "enum": ["IMPS", "NEFT", "UPI"]},
                    "fee": {"type": "number"},
                },
                "required": ["to_account_no", "amount"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_mini_statement",
            "description": "Read latest transactions from the customer's transactions ledger.",
            "parameters": {
                "type": "object",
                "properties": {
                    "account_no": {"type": "string"},
                    "limit": {"type": "integer"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "stop_cheque",
            "description": "Initiate stop payment for a cheque with Transaction OTP.",
            "parameters": {
                "type": "object",
                "properties": {
                    "account_no": {"type": "string"},
                    "cheque_number": {"type": "string"},
                    "reason": {"type": "string"},
                },
                "required": ["cheque_number"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "request_cheque_book",
            "description": "Initiate a new cheque book request with Transaction OTP.",
            "parameters": {
                "type": "object",
                "properties": {
                    "account_no": {"type": "string"},
                    "leaves": {"type": "integer"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "raise_fraud_dispute",
            "description": "Log a traceable fraud/dispute service request (SRN) in service_requests.",
            "parameters": {
                "type": "object",
                "properties": {
                    "card_or_account": {"type": "string"},
                    "amount": {"type": "number"},
                    "description": {"type": "string"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "confirm_transaction_otp",
            "description": "Verify the 6-digit Transaction OTP and atomically commit the staged core banking operation.",
            "parameters": {
                "type": "object",
                "properties": {
                    "otp": {"type": "string", "description": "6-digit Transaction OTP (demo: 123456)"},
                },
                "required": ["otp"],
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
ALLOWED_ORIGINS = [
    origin.strip().rstrip("/")
    for origin in os.getenv("ALLOWED_ORIGINS", "http://localhost:5173").split(",")
    if origin.strip()
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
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


def _strip_reasoning_and_dedupe(text: str) -> str:
    """Strip chain-of-thought tags, leaked internal monologue, and duplicate consecutive sentences."""
    if not text:
        return ""
    cleaned = re.sub(r"<(?:think|reasoning|thought|analysis)>.*?</(?:think|reasoning|thought|analysis)>", " ", text, flags=re.IGNORECASE | re.DOTALL)
    cleaned = re.sub(r"</?(?:think|reasoning|thought|analysis)>", " ", cleaned, flags=re.IGNORECASE)
    # Remove leaked internal planning monologue sentences if a reasoning model spills prose outside tags
    monologue_patterns = (
        r"\bWe need to finalize[^.!?।]*[.!?।]?",
        r"\bThe user hasn['’]t responded[^.!?।]*[.!?।]?",
        r"\bLet['’]s check (?:the |what )?[^.!?।]*(?:instructions|tools|policy)[^.!?।]*[.!?।]?",
        r"\bI should (?:check|call|respond|follow)[^.!?।]*[.!?।]?",
    )
    for pat in monologue_patterns:
        cleaned = re.sub(pat, " ", cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(r"\s+", " ", cleaned, flags=re.UNICODE).strip()

    # Deduplicate consecutive repeated sentences (normalized by lowercase alphanumeric/Indic chars)
    parts = [p.strip() for p in re.split(r"(?<=[.!?।])\s+", cleaned) if p.strip()]
    deduped: list[str] = []
    seen_sigs: set[str] = set()
    for part in parts:
        sig = re.sub(r"[\W_]+", "", part.lower(), flags=re.UNICODE)
        if sig and sig in seen_sigs:
            continue
        if sig:
            seen_sigs.add(sig)
        deduped.append(part)
    return " ".join(deduped).strip() if deduped else cleaned


def _clean_for_tts(text: str) -> str:
    """Strip markdown, brackets, and emojis before sending text to TTS while preserving Devanagari."""
    cleaned = re.sub(r"[*_#`~\[\]()]", " ", text, flags=re.UNICODE)
    cleaned = re.sub(r"[\U0001F300-\U0001FAFF]", "", cleaned, flags=re.UNICODE)
    cleaned = re.sub(r"\s+", " ", cleaned, flags=re.UNICODE).strip()
    return cleaned


def _enforce_consistent_script(text: str, turn_lang_label: str) -> str:
    """Clean markdown & reasoning while strictly NEVER stripping Devanagari/regional words cleanly out of Hinglish/Hindi."""
    raw_in = (text or "").strip()
    if not raw_in:
        return ""
    stripped_reasoning = _strip_reasoning_and_dedupe(raw_in)
    baseline = stripped_reasoning or raw_in
    sanitized = _clean_for_tts(baseline)

    # Safety check: if sanitization shrinks a non-empty reply to < 15 chars or deletes substantial word content, bypass & warn
    in_words = len(re.findall(r"[A-Za-z0-9\u0900-\u097F\u0A80-\u0AFF]+", baseline))
    out_words = len(re.findall(r"[A-Za-z0-9\u0900-\u097F\u0A80-\u0AFF]+", sanitized))
    if (len(baseline) >= 15 and len(sanitized) < 15) or (in_words >= 4 and out_words < in_words * 0.6):
        print(f"[SANITIZER WARN] Bypassed destructive post-processing (in_len={len(baseline)}, out_len={len(sanitized)})")
        return baseline
    return sanitized


MARATHI_UNIQUE_KEYWORDS = {
    "माझे", "माझ्या", "मला", "आहे", "आहेत", "शिल्लक", "ठेव", "व्याज", "माहिती",
    "किती", "तुमचा", "तुमच्या", "माहित", "बँकेचे", "नाहीत", "हवी", "करा",
}
HINDI_DEV_MARKERS = {
    "मेरा", "मेरी", "मुझे", "है", "हैं", "हूँ", "बताइए", "चाहिए", "कृपया",
    "करना", "करवाना", "कॉल", "बोल", "सकते", "सकता", "सकती", "दीजिए",
}


def _detect_explicit_language_switch(text: str) -> tuple[str, str] | None:
    """Detect explicit caller request to switch conversation language."""
    low = (text or "").lower()
    if any(p in low for p in ("speak in english", "talk in english", "english please", "in english", "अंग्रेजी में", "english mein")):
        return "en-IN", "English"
    if any(p in low for p in ("speak in gujarati", "talk in gujarati", "in gujarati", "gujarati mein", "ગુજરાતીમાં")):
        return "gu-IN", "Gujarati"
    if any(p in low for p in ("speak in marathi", "talk in marathi", "in marathi", "marathi mein", "मराठीत", "मराठी में")):
        return "mr-IN", "Marathi"
    if any(p in low for p in ("speak in hindi", "talk in hindi", "hindi mein", "in hindi", "हिंदी में", "हिन्दी में")):
        return "hi-IN", "Hindi"
    if "hinglish" in low:
        return "hi-IN", "Hinglish"
    return None


def _detect_language(text: str, stt_lang: str | None = None) -> tuple[str, str]:
    """Detect turn language (en-IN, hi-IN, gu-IN, mr-IN) from switches, script, keywords, or STT code."""
    explicit = _detect_explicit_language_switch(text)
    if explicit:
        return explicit

    low = text.lower()
    if re.search(r"[\u0A80-\u0AFF]", text) or (stt_lang and stt_lang.startswith("gu")):
        return "gu-IN", "Gujarati"

    if re.search(r"[\u0900-\u097F]", text):
        dev_words = set(re.findall(r"[\u0900-\u097F]+", text))
        if dev_words & HINDI_DEV_MARKERS and not (dev_words & {"माझे", "माझ्या", "मला", "आहे", "आहेत"}):
            return "hi-IN", "Hindi"
        if (stt_lang and stt_lang.startswith("mr")) or (dev_words & MARATHI_UNIQUE_KEYWORDS):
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
_GROQ_HTTP_CLIENT: httpx.AsyncClient | None = None
_GROQ_ASYNC_CLIENT: AsyncGroq | None = None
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


def _get_groq_async_client() -> AsyncGroq | None:
    """Return a persistent AsyncGroq client backed by a warm httpx.AsyncClient keep-alive pool."""
    global _GROQ_HTTP_CLIENT, _GROQ_ASYNC_CLIENT
    groq_key = os.getenv("GROQ_API_KEY", "").strip()
    if not groq_key:
        return None
    if _GROQ_ASYNC_CLIENT is None:
        _GROQ_HTTP_CLIENT = httpx.AsyncClient(
            timeout=20.0,
            limits=httpx.Limits(max_keepalive_connections=20, max_connections=40),
        )
        _GROQ_ASYNC_CLIENT = AsyncGroq(
            api_key=groq_key,
            http_client=_GROQ_HTTP_CLIENT,
            max_retries=0,
        )
    return _GROQ_ASYNC_CLIENT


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


async def _synthesize_single_tts_clip(sentence: str, language_code: str = "hi-IN") -> dict[str, Any]:
    """Generate a single concise WAV clip via persistent AsyncSarvamAI (bulbul:v3)."""
    clean_text = _clean_for_tts(sentence)
    client = _get_sarvam_async_client()
    if client is None or not clean_text:
        return {"event": "tts_audio", "format": "fallback_text", "text": clean_text, "audio_base64": None, "audio_clips": []}
    try:
        t0 = time.perf_counter()
        resp = await client.text_to_speech.convert(
            text=clean_text[:500],
            language_code=language_code,
            speaker="priya",
            model="bulbul:v3",
            speech_sample_rate=8000,
            enable_preprocessing=True,
            enable_cached_responses=True,
            output_audio_codec="wav",
        )
        audios = getattr(resp, "audios", None) or (resp.get("audios") if isinstance(resp, dict) else None)
        if audios and audios[0]:
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0)
            print(f"[SARVAM TTS OK] lang={language_code} sentences=1 time={elapsed_ms}ms bytes={len(audios[0])}", flush=True)
            return {
                "event": "tts_audio",
                "format": "wav",
                "text": clean_text,
                "audio_base64": audios[0],
                "audio_clips": [],
            }
    except Exception as exc:
        print(f"[SARVAM TTS ERROR] {exc}", flush=True)
    return {"event": "tts_audio", "format": "fallback_text", "text": clean_text, "audio_base64": None, "audio_clips": []}


async def _synthesize_tts(text: str, language_code: str = "hi-IN") -> dict[str, Any]:
    """Generate WAV audio via parallel sentence-level Sarvam AI TTS over a warm HTTP pool."""
    clean_text = _clean_for_tts(text)
    client = _get_sarvam_async_client()
    if client is None or not clean_text:
        return {"event": "tts_audio", "format": "fallback_text", "text": clean_text, "audio_base64": None, "audio_clips": []}

    sentences = _split_sentences_for_tts(clean_text[:500]) if len(clean_text) > 260 else [clean_text[:500]]
    if len(sentences) > 2:
        sentences = [sentences[0], " ".join(sentences[1:])]

    if len(sentences) == 1:
        return await _synthesize_single_tts_clip(sentences[0], language_code)

    try:
        t0 = time.perf_counter()
        results = await asyncio.gather(*[_synthesize_single_tts_clip(s, language_code) for s in sentences], return_exceptions=True)
        clips = [r["audio_base64"] for r in results if isinstance(r, dict) and r.get("audio_base64")]
        if clips:
            combined_b64 = _concat_wav_base64(clips)
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0)
            print(f"[SARVAM TTS OK] lang={language_code} sentences={len(sentences)} time={elapsed_ms}ms bytes={len(combined_b64 or clips[0])}", flush=True)
            return {
                "event": "tts_audio",
                "format": "wav",
                "text": clean_text,
                "audio_base64": combined_b64 or clips[0],
                "audio_clips": clips if combined_b64 is None else [],
            }
    except Exception as exc:
        print(f"[SARVAM TTS ERROR] {exc}", flush=True)

    return {"event": "tts_audio", "format": "fallback_text", "text": clean_text, "audio_base64": None, "audio_clips": []}


_ORIG_SYNTHESIZE_TTS = _synthesize_tts


@app.on_event("startup")
async def _warm_sarvam_tts() -> None:
    """Introspect SQLite schemas and pre-warm persistent Sarvam & Groq keep-alive clients + greeting audio."""
    global _WARMED_GREETING_TTS
    try:
        introspect_schemas(DB_PATH)
    except Exception as db_exc:
        print(f"[DB SCHEMA INTROSPECT WARN] {db_exc}")
    try:
        await asyncio.to_thread(get_retriever)
    except Exception as rag_exc:
        print(f"[RAG WARMUP WARN] {rag_exc}")
    try:
        _get_sarvam_async_client()
        groq_client = _get_groq_async_client()
        if groq_client is not None and _GROQ_HTTP_CLIENT is not None:
            try:
                await asyncio.wait_for(_GROQ_HTTP_CLIENT.head("https://api.groq.com"), timeout=3.0)
            except Exception:
                pass
        _WARMED_GREETING_TTS = await _synthesize_tts(GREETING_TEXT, "en-IN")
    except Exception as exc:
        print(f"[CLIENT WARMUP WARN] {exc}")


@app.on_event("shutdown")
async def _close_sarvam_http() -> None:
    """Close persistent Sarvam and Groq httpx.AsyncClient pools cleanly."""
    global _SARVAM_HTTP_CLIENT, _SARVAM_ASYNC_CLIENT, _GROQ_HTTP_CLIENT, _GROQ_ASYNC_CLIENT
    if _SARVAM_HTTP_CLIENT is not None:
        await _SARVAM_HTTP_CLIENT.aclose()
        _SARVAM_HTTP_CLIENT = None
        _SARVAM_ASYNC_CLIENT = None
    if _GROQ_HTTP_CLIENT is not None:
        await _GROQ_HTTP_CLIENT.aclose()
        _GROQ_HTTP_CLIENT = None
        _GROQ_ASYNC_CLIENT = None


def _is_wav_silent(audio_bytes: bytes, rms_threshold: float = 0.004) -> bool:
    """Return True if a WAV payload decodes cleanly to near-silence."""
    try:
        import struct
        with wave.open(io.BytesIO(audio_bytes), "rb") as wf:
            sampwidth = wf.getsampwidth()
            frames = wf.readframes(wf.getnframes())
            if not frames or sampwidth != 2:
                return len(frames) == 0
            count = len(frames) // 2
            if count == 0:
                return True
            samples = struct.unpack(f"<{count}h", frames[: count * 2])
            mean_sq = sum((s / 32768.0) ** 2 for s in samples) / count
            return (mean_sq ** 0.5) < rms_threshold
    except Exception:
        return False


def _validate_incoming_audio(audio_base64: str, mime_type: str = "audio/webm", min_bytes: int = 3072) -> tuple[bytes | None, str]:
    """Decode and validate incoming audio bytes before invoking Sarvam STT."""
    if not audio_base64 or not str(audio_base64).strip():
        return None, "empty_base64"
    try:
        b64_payload = audio_base64.split(",", 1)[-1] if "," in audio_base64 else audio_base64
        audio_bytes = base64.b64decode(b64_payload)
    except Exception:
        return None, "invalid_base64"
    if not audio_bytes:
        return None, "empty_bytes"
    if len(audio_bytes) < min_bytes:
        return None, f"too_small:{len(audio_bytes)}"
    if "wav" in (mime_type or "").lower() and _is_wav_silent(audio_bytes):
        return None, "silent_wav"
    return audio_bytes, "ok"


def _resolve_stt_language_code(
    guard: SessionGuard | None = None,
    session_lang_code: str = "en-IN",
    session_lang_label: str = "English",
    session_lang_locked: bool = False,
) -> str:
    """Lock Sarvam STT language_code when session language is set to Hindi or locked to English; keep Hinglish/auto-detect as 'unknown'."""
    if guard is not None and guard.language_locked:
        if guard.preferred_language_label == "Hinglish":
            return "unknown"
        if guard.preferred_language_label == "Hindi" or guard.preferred_language == "hi-IN":
            return "hi-IN"
        if guard.preferred_language_label == "English" or guard.preferred_language == "en-IN":
            return "en-IN"
        return "unknown"
    if session_lang_locked and session_lang_label != "Hinglish":
        if session_lang_label == "Hindi" or session_lang_code == "hi-IN":
            return "hi-IN"
    return "unknown"


def _hindi_repeat_reply() -> str:
    return "माफ़ कीजिए, आवाज़ साफ़ नहीं आ रही थी—क्या आप कृपया हिंदी में दोबारा बोल सकते हैं?"


def _is_unexpected_gujarati_in_hindi_mode(
    text: str,
    turn_lang_label: str,
    guard: SessionGuard,
) -> bool:
    """Detect mis-transcribed Gujarati script while session is Hindi (excluding explicit switches or transfer-confirm 'હા.')."""
    if turn_lang_label != "Hindi" or not text:
        return False
    if guard.awaiting_transfer_confirm:
        return False
    if _detect_explicit_language_switch(text) is not None:
        return False
    return bool(re.search(r"[\u0A80-\u0AFF]", text))


async def _transcribe_stt(
    audio_base64: str,
    mime_type: str = "audio/webm",
    guard: SessionGuard | None = None,
    predecoded_bytes: bytes | None = None,
    session_lang_code: str = "en-IN",
    session_lang_label: str = "English",
    session_lang_locked: bool = False,
) -> tuple[str, str | None]:
    """Transcribe audio asynchronously via persistent Sarvam AI STT (saaras:v4, mode='codemix')."""
    client = _get_sarvam_async_client()
    if client is None:
        return "", None
    try:
        if predecoded_bytes is not None:
            audio_bytes = predecoded_bytes
        else:
            audio_bytes, reason = _validate_incoming_audio(audio_base64, mime_type)
            if audio_bytes is None:
                print(f"[SARVAM STT SKIP] reason={reason}", flush=True)
                return "", None

        clean_mime = (mime_type or "audio/webm").split(";")[0].strip()
        ext = "wav" if "wav" in clean_mime else "webm"
        filename = f"audio.{ext}"
        stt_req_lang = _resolve_stt_language_code(
            guard=guard,
            session_lang_code=session_lang_code,
            session_lang_label=session_lang_label,
            session_lang_locked=session_lang_locked,
        )

        resp = await asyncio.wait_for(
            client.speech_to_text.transcribe(
                file=(filename, io.BytesIO(audio_bytes), clean_mime),
                language_code=stt_req_lang,
                model="saaras:v4",
                mode="codemix",
            ),
            timeout=15.0,
        )
        transcript = getattr(resp, "transcript", "") or (resp.get("transcript", "") if isinstance(resp, dict) else "")
        lang = getattr(resp, "language_code", None) or (resp.get("language_code") if isinstance(resp, dict) else None)
        print(f"[SARVAM STT OK] req_lang={stt_req_lang} bytes={len(audio_bytes)} lang={lang} transcript={transcript!r}", flush=True)
        return (transcript or "").strip(), lang
    except Exception as exc:
        status_code = getattr(exc, "status_code", None)
        if status_code is None:
            resp_obj = getattr(exc, "response", None)
            status_code = getattr(resp_obj, "status_code", None)
        err_msg = str(exc)
        if status_code == 400 or "status_code: 400" in err_msg.lower() or "bad request" in err_msg.lower():
            print(f"[SARVAM STT IGNORED 400] Empty/corrupt audio chunk ignored: {err_msg}", flush=True)
            return "", None
        if status_code in {402, 403, 429} or any(code in err_msg for code in ("402", "403", "429")):
            msg = f"[SARVAM STT HTTP {status_code or 'ERR'}] {err_msg[:240]}"
            print(msg, flush=True)
            if guard is not None:
                guard.last_error = msg
            return "", None
        print(f"[SARVAM STT ERROR] {err_msg}", flush=True)
        if guard is not None:
            guard.last_error = f"[SARVAM STT] {err_msg[:240]}"
        return "", None


def _guard_event(guard: SessionGuard, hints: list[str] | None = None) -> dict[str, Any]:
    """Build a guard_update WebSocket event payload including sanitized last_error."""
    is_otp_stage = guard.state in {SessionState.ASK_OTP, SessionState.OTP_SENT} or guard.pending_tx_action is not None
    return {
        "event": "guard_update",
        "state": guard.state.value,
        "cif_id": guard.cif_id,
        "active_otp": "123456" if (is_otp_stage and guard.cif_id == "CIF9999") else None,
        "pending_action": guard.pending_action,
        "pending_tx_action": guard.pending_tx_action.get("summary") if guard.pending_tx_action else None,
        "last_error": guard.last_error,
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
        guard._ensure_core_tables(conn)
        mapping_rows = conn.execute("SELECT * FROM acct_debit_card_mapping").fetchall()
        card_map = {
            str(m["Account Type"]): str(m["Debit Card"])
            for m in mapping_rows
            if m["Account Type"] and m["Debit Card"]
        }
        rel_accounts = [
            {"account_masked": mask_number(r["account_no"]), "type": r["account_type"], "balance": r["balance"], "status": r["status"], "block_reason": r["block_reason"], "blocked_until": r["blocked_until"]}
            for r in conn.execute("SELECT * FROM accounts WHERE cif_id = ? ORDER BY rowid ASC", (guard.cif_id,)).fetchall()
        ]
        rel_cards = [
            {"card_last4": r["card_last4"], "category": r["card_category"], "type": r["card_type"], "status": r["status"], "block_reason": r["block_reason"], "blocked_until": r["blocked_until"], "ecom_enabled": bool(r["ecom_enabled"]), "intl_enabled": bool(r["intl_enabled"]), "daily_limit": r["daily_limit"]}
            for r in conn.execute("SELECT * FROM cards WHERE cif_id = ? ORDER BY rowid ASC", (guard.cif_id,)).fetchall()
        ]
        rel_fds = [
            {"fd_id": r["fd_id"], "principal": r["principal"], "tenure_days": r["tenure_days"], "interest_rate": r["interest_rate"], "maturity_date": r["maturity_date"], "status": r["status"]}
            for r in conn.execute("SELECT * FROM fds WHERE cif_id = ? ORDER BY created_at DESC", (guard.cif_id,)).fetchall()
        ]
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
    age_years, is_sr = compute_is_senior(row.get("DOB"))
    return strip_credential_fields({
        "name": row.get("Customer Name"),
        "cif_id": row.get("CIF ID"),
        "age": age_years,
        "is_senior": is_sr,
        "savings_accounts": accounts,
        "accounts": rel_accounts,
        "cards": rel_cards,
        "fds": rel_fds,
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


def _format_kb_excerpts(kb_hit: dict[str, Any], max_chars: int = 2400) -> str:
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
    scoped: dict[str, Any] = {
        "name": full_name,
        "first_name": first_name,
        "age": ctx_data.get("age"),
        "is_senior": bool(ctx_data.get("is_senior", False)),
    }

    if any(k in low for k in ("balance", "savings", "salary", "account", "khata", "freeze", "unblock", "4521", "4512", "4599")):
        scoped["savings_accounts"] = ctx_data.get("savings_accounts")
        scoped["accounts"] = ctx_data.get("accounts")
    if any(k in low for k in ("transaction", "statement", "last 5", "recent", "spent", "len den")):
        scoped["recent_transactions"] = ctx_data.get("recent_transactions")
    if any(k in low for k in ("fd", "fixed deposit", "maturity", "एफडी", "deposit")):
        scoped["fd_balance"] = ctx_data.get("fd_balance")
        scoped["fd_interest_rate"] = ctx_data.get("fd_interest_rate")
        scoped["fd_maturity_date"] = ctx_data.get("fd_maturity_date")
        scoped["fds"] = ctx_data.get("fds")
    if any(k in low for k in ("loan", "emi")):
        scoped["loan_balance"] = ctx_data.get("loan_balance")
        scoped["emi_amount"] = ctx_data.get("emi_amount")
        scoped["emi_due_date"] = ctx_data.get("emi_due_date")
    if any(k in low for k in ("credit card", "outstanding", "cc ", "6712")):
        scoped["credit_card"] = ctx_data.get("credit_card")
        scoped["credit_card_type"] = ctx_data.get("credit_card_type")
        scoped["credit_card_outstanding"] = ctx_data.get("credit_card_outstanding")
        scoped["credit_card_due_date"] = ctx_data.get("credit_card_due_date")
    if any(k in low for k in ("debit", "ecom", "pos", "atm", "block", "unblock", "card", "4455", "5566", "7788")):
        scoped["cards"] = ctx_data.get("cards")
        scoped["debit_card"] = ctx_data.get("debit_card")
        scoped["debit_card_status"] = ctx_data.get("debit_card_status")
        scoped["ecom_status"] = ctx_data.get("ecom_status")
        scoped["pos_status"] = ctx_data.get("pos_status")
        scoped["atm_status"] = ctx_data.get("atm_status")
        if "credit" not in low:
            scoped.setdefault("credit_card", ctx_data.get("credit_card"))
            scoped.setdefault("credit_card_type", ctx_data.get("credit_card_type"))

    if len(scoped) <= 4:
        # Fallback if a specific query used unfamiliar wording: expose savings accounts & FDs summary
        scoped["savings_accounts"] = ctx_data.get("savings_accounts")
        scoped["accounts"] = ctx_data.get("accounts")
        scoped["fds"] = ctx_data.get("fds")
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
    guard: SessionGuard | None = None,
) -> tuple[str, str, bool]:
    """Enforce explicit language locks persistently across all replies, TTS, and error fallbacks."""
    explicit = _detect_explicit_language_switch(raw_user_text)
    if explicit:
        code, label = explicit
        if guard is not None:
            guard.preferred_language = code
            guard.preferred_language_label = label
            guard.language_locked = True
        return code, label, True

    if guard is not None and guard.language_locked:
        return guard.preferred_language, guard.preferred_language_label, True

    if re.fullmatch(r"[\d\s\-+]+", raw_user_text.strip()):
        return session_lang_code, session_lang_label, session_lang_locked
    cleaned = re.sub(r"[.,।?!]+", " ", raw_user_text).strip()
    tokens = [t for t in cleaned.split() if t]
    if session_lang_locked and len(tokens) <= 3:
        return session_lang_code, session_lang_label, True
    detected_code, detected_label = _detect_language(raw_user_text, stt_lang)
    if guard is not None:
        guard.preferred_language = detected_code
        guard.preferred_language_label = detected_label
    return detected_code, detected_label, True


def _technical_error_fallback(guard: SessionGuard, lang_code: str, lang_label: str) -> str:
    """Error fallback strictly honoring locked session language; NEVER auto-hangup or over-escalate on errors."""
    guard.record_tech_error()
    active_code = guard.preferred_language if guard.language_locked else lang_code
    active_label = guard.preferred_language_label if guard.language_locked else lang_label
    is_gu = active_code == "gu-IN" or active_label == "Gujarati"
    is_mr = active_code == "mr-IN" or active_label == "Marathi"
    is_hi = active_code == "hi-IN" or active_label in {"Hindi", "Hinglish"}

    if is_gu:
        return "માફ કરશો, થોડી ટેકનિકલ ખામી આવી હતી—શું તમે કૃપા કરીને તમારો પ્રશ્ન ફરીથી કહી શકો છો?"
    if is_mr:
        return "माफ करा, थोडी तांत्रिक अडचण आली होती—कृपया तुमचा प्रश्न पुन्हा सांगू शकाल का?"
    if is_hi:
        return "माफ़ कीजिए, अभी थोड़ी तकनीकी दिक्कत आ गई थी—क्या आप कृपया अपना सवाल दोबारा बोल सकते हैं?"
    return "Sorry, I hit a brief technical glitch—could you please repeat your question?"


TRIVIAL_CONFIRM_WORDS = {
    "yes", "haan", "ha", "han", "ji", "no", "nahi", "nhi", "na", "ok", "okay",
    "sure", "yep", "yeah", "nope", "hello", "hi", "hey", "thanks", "thank", "you",
    "dhanyavaad", "shukriya", "bye", "नमस्ते", "हाँ", "हां", "नहीं", "जी", "ठीक",
    "अच्छा", "हो", "ના", "હા", "નહીં", "नाही", "होय",
}


def _is_trivial_non_rag_turn(user_text: str, guard: SessionGuard, skip_groq_reply: bool = False) -> bool:
    """Return True when RAG retrieval is unnecessary (short confirmations, phone/CIF/OTP inputs, or non-KB states)."""
    if skip_groq_reply:
        return True
    if guard.state not in {SessionState.UNVERIFIED, SessionState.AUTHENTICATED, SessionState.COMMITTED}:
        return True
    if guard.awaiting_transfer_confirm or guard.pending_tx_action is not None or guard.pending_action is not None:
        return True
    cleaned = re.sub(r"[.,।?!]+", " ", (user_text or "").strip().lower()).strip()
    if not cleaned or len(cleaned) <= 3:
        return True
    if re.fullmatch(r"(?:cif\s*)?[\d\s\-+]{4,14}", cleaned):
        return True
    words = [w for w in cleaned.split() if w]
    if len(words) <= 3 and all(w in TRIVIAL_CONFIRM_WORDS or w.isdigit() for w in words):
        return True
    return False


def _sanitize_history_tool_pairs(history: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Drop any orphaned role='tool' messages or unanswered assistant tool_calls so Groq never receives invalid history."""
    cleaned: list[dict[str, Any]] = []
    i = 0
    n = len(history)
    while i < n:
        msg = history[i]
        role = msg.get("role")
        if role == "tool":
            # Orphaned tool message without a preceding assistant tool_calls
            i += 1
            continue
        if role == "assistant" and msg.get("tool_calls"):
            expected_ids = [str(tc.get("id") or "") for tc in (msg.get("tool_calls") or []) if tc.get("id")]
            j = i + 1
            tool_msgs: list[dict[str, Any]] = []
            seen_ids: set[str] = set()
            while j < n and history[j].get("role") == "tool":
                tid = str(history[j].get("tool_call_id") or "")
                if tid:
                    seen_ids.add(tid)
                tool_msgs.append(history[j])
                j += 1
            if expected_ids and all(eid in seen_ids for eid in expected_ids):
                cleaned.append(msg)
                cleaned.extend(tool_msgs)
            elif msg.get("content"):
                cleaned.append({"role": "assistant", "content": msg["content"]})
            i = j
            continue
        cleaned.append(msg)
        i += 1
    return cleaned


def _build_trimmed_groq_messages(
    messages: list[dict[str, Any]],
    guard: SessionGuard,
    turn_directives: list[dict[str, Any]],
    max_turns: int = 10,
) -> list[dict[str, Any]]:
    """Trim history on clean user-turn boundaries and guarantee intact tool_call -> tool pairs."""
    base_sys = messages[:1] if messages else [{"role": "system", "content": SYSTEM_PROMPT}]
    acct_summary_str = ""
    if guard.can_lookup_personal_data() and guard.cif_id:
        try:
            with get_db_connection(guard.db_path) as sconn:
                ac_rows = sconn.execute("SELECT account_no, account_type, balance, status FROM accounts WHERE cif_id = ? ORDER BY rowid ASC", (guard.cif_id,)).fetchall()
                cd_rows = sconn.execute("SELECT card_last4, card_category, status FROM cards WHERE cif_id = ? ORDER BY rowid ASC", (guard.cif_id,)).fetchall()
                fd_rows = sconn.execute("SELECT fd_id, principal, interest_rate, status FROM fds WHERE cif_id = ? AND status='ACTIVE' ORDER BY created_at DESC", (guard.cif_id,)).fetchall()
            if ac_rows:
                active_ac = [r for r in ac_rows if str(r["status"]).upper() == "ACTIVE"]
                other_ac = [r for r in ac_rows if str(r["status"]).upper() != "ACTIVE"]
                if active_ac:
                    acct_summary_str += " | ACTIVE_ACCOUNTS=" + ",".join(
                        f"{str(r['account_no'])[-4:]}:{str(r['account_type']).replace('AU ','').replace(' Account','')}:{float(r['balance']):.0f}"
                        for r in active_ac
                    )
                else:
                    acct_summary_str += " | ACTIVE_ACCOUNTS=NONE"
                if other_ac:
                    acct_summary_str += " | OTHER_ACCOUNTS=" + ",".join(
                        f"{str(r['account_no'])[-4:]}:{str(r['account_type']).replace('AU ','').replace(' Account','')}:{r['status']}"
                        for r in other_ac
                    )
            else:
                acct_summary_str += " | ACTIVE_ACCOUNTS=NONE"
            if cd_rows:
                acct_summary_str += " | CARDS=" + ",".join(
                    f"{r['card_last4']}:{r['card_category']}:{r['status']}"
                    for r in cd_rows
                )
            else:
                acct_summary_str += " | CARDS=NONE"
            if fd_rows:
                acct_summary_str += f" | active_fds_total={sum(float(r['principal']) for r in fd_rows):.0f}(" + ",".join(f"{r['fd_id']}:{float(r['principal']):.0f}@{r['interest_rate']}%" for r in fd_rows) + ")"
        except Exception:
            pass
    cif_label = (f"{guard.cif_id[:3]}****" if guard.cif_id and len(guard.cif_id) > 3 else "MASKED") if guard.cif_id else "NONE"
    state_summary = {
        "role": "system",
        "content": (
            f"[SESSION SUMMARY] auth_state={guard.state.value} | "
            f"CIF_ID={cif_label} (NOT a bank account number) | "
            f"language={guard.preferred_language_label} ({guard.preferred_language}) locked={guard.language_locked} | "
            f"active_entity={json.dumps(guard.active_entity) if guard.active_entity else 'NONE'} | "
            f"pending_fd={json.dumps(guard.pending_fd, ensure_ascii=False) if guard.pending_fd else 'NONE'} | "
            f"pending_tx={guard.pending_tx_action['action'] if guard.pending_tx_action else 'NONE'}"
            f"{acct_summary_str}"
        ),
    }
    raw_history = messages[1:] if len(messages) > 1 else []
    user_indices = [i for i, m in enumerate(raw_history) if m.get("role") == "user"]
    if len(user_indices) > max_turns:
        trimmed_raw = raw_history[user_indices[-max_turns]:]
    else:
        trimmed_raw = raw_history
    safe_history = _sanitize_history_tool_pairs(trimmed_raw)
    return base_sys + [state_summary] + safe_history + turn_directives


def _select_tools_for_turn(user_text: str, guard: SessionGuard, all_tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Select compact domain-relevant tool subset to stay well below Groq 8,000 TPM limits."""
    public_names = {"search_knowledge_base", "get_fd_rate", "escalate_to_human"}
    if not guard.can_lookup_personal_data():
        return [t for t in all_tools if t["function"]["name"] in public_names]

    low = (user_text or "").lower()
    selected: set[str] = {"get_account_summary", "confirm_transaction_otp", "escalate_to_human"}
    if any(k in low for k in ("fd", "fixed deposit", "एफडी", "deposit", "renew", "maturity", "lakh", "month")):
        selected |= {"book_fixed_deposit", "renew_fixed_deposit", "close_fixed_deposit", "get_fd_rate"}
    if any(k in low for k in ("freeze", "unblock", "salary", "4512", "4599", "4521", "transfer", "send", "imps", "neft", "upi", "balance", "फ्रीज", "फ्रीज़", "अकाउंट", "खाता")):
        selected |= {"freeze_account", "unblock_account", "transfer_funds", "get_mini_statement"}
    if any(k in low for k in ("card", "4455", "5566", "7788", "6712", "block", "ecom", "pos", "atm", "limit", "replace", "कार्ड")):
        selected |= {"block_card", "unblock_card", "replace_card", "update_card_controls", "get_debit_card_controls", "update_debit_card_controls"}
    if any(k in low for k in ("statement", "transaction", "history", "cheque", "check", "dispute", "fraud")):
        selected |= {"get_mini_statement", "stop_cheque", "request_cheque_book", "raise_fraud_dispute"}
    if any(k in low for k in ("rate", "loan", "fee", "charge", "mutual", "insurance", "locker", "nri", "kb")):
        selected |= {"search_knowledge_base", "get_fd_rate"}
    if len(selected) <= 3:
        selected |= {"freeze_account", "unblock_account", "book_fixed_deposit", "unblock_card", "transfer_funds", "get_mini_statement"}
    return [t for t in all_tools if t["function"]["name"] in selected]


def _format_tool_result_reply(
    tool_res: dict[str, Any],
    lang_code: str,
    lang_label: str,
) -> str:
    """Build a crisp localized deterministic reply straight from a tool result if LLM follow-up fails."""
    status = str(tool_res.get("status") or "").upper()
    is_hi = lang_code == "hi-IN" or lang_label in {"Hindi", "Hinglish"}
    is_mr = lang_code == "mr-IN" or lang_label == "Marathi"
    is_gu = lang_code == "gu-IN" or lang_label == "Gujarati"

    if status == "PENDING_TRANSACTION_OTP":
        action = str(tool_res.get("action") or "")
        meta = tool_res.get("meta") if isinstance(tool_res.get("meta"), dict) else None
        if action == "book_fixed_deposit" and meta and meta.get("amount") and meta.get("tenure_days") and meta.get("rate_percent") is not None:
            return format_fd_otp_message(
                amount=float(meta["amount"]),
                tenure_days=int(meta["tenure_days"]),
                rate_percent=float(meta["rate_percent"]),
                account_name=str(meta.get("account_name") or "AU Savings"),
                account_last4=str(meta.get("account_last4") or ""),
                lang_code=lang_code,
                lang_label=lang_label,
                tenure_months=meta.get("tenure_months"),
            )
        summary = str(tool_res.get("summary") or "your request")
        if lang_label == "Hinglish":
            return f"Ji, maine {summary} ke liye aapke registered mobile number par 6-digit Transaction OTP bhej diya hai. Kripya confirmation ke liye woh OTP batayein."
        if is_hi:
            return f"जी, मैंने {summary} के लिए आपके पंजीकृत मोबाइल नंबर पर 6 अंकों का ट्रांज़ैक्शन OTP भेज दिया है। कृपया पुष्टि के लिए वह OTP बताइए।"
        if is_mr:
            return f"{summary} साठी मी तुमच्या नोंदणीकृत मोबाइल नंबरवर 6-अंकी OTP पाठवला आहे. कृपया तो OTP सांगा."
        if is_gu:
            return f"{summary} માટે મેં તમારા રજિસ્ટર્ડ મોબાઇલ નંબર પર 6-અંકનો OTP મોકલ્યો છે. કૃપા કરીને OTP જણાવો (ડેમો OTP: 123456)."
        return f"I have sent a 6-digit Transaction OTP to your registered mobile number to confirm {summary}. Please share the OTP to proceed."
    if status == "COMMITTED":
        ref = tool_res.get("reference_id") or tool_res.get("fd_id") or tool_res.get("utr") or ""
        bal_part = f" Updated balance: ₹{float(tool_res['updated_balance']):,.2f}." if "updated_balance" in tool_res else ""
        rate_part = f" Interest rate: {tool_res['rate_percent']}% p.a." if "rate_percent" in tool_res else ""
        if is_hi:
            if tool_res.get("action") == "book_fixed_deposit" and lang_label == "Hindi":
                hi_rate = f" ब्याज दर: {tool_res['rate_percent']}% सालाना।" if "rate_percent" in tool_res else ""
                hi_bal = f" नया बैलेंस: ₹{float(tool_res['updated_balance']):,.2f}।" if "updated_balance" in tool_res else ""
                return f"आपकी FD सफलतापूर्वक बुक हो गई है। संदर्भ संख्या {ref} है।{hi_rate}{hi_bal}"
            return f"आपका अनुरोध सफलतापूर्वक पूरा हो गया है। संदर्भ संख्या {ref} है।{rate_part}{bal_part}"
        return f"Your request has been completed. Reference ID {ref}.{rate_part}{bal_part}"
    if status in {"REJECTED", "NO_OP", "ERROR", "DISAMBIGUATION_NEEDED", "SLOTS_NEEDED"} and tool_res.get("message"):
        return str(tool_res["message"])
    return ""


_FAKE_TX_OTP_PATTERNS = (
    r"\bstaged\b",
    r"\btransaction\s+otp\b",
    r"\btx\s+otp\b",
    r"\botp\s+just\s+sent\b",
    r"\botp\s+has\s+been\s+sent\b",
    r"\bsent\s+(?:you\s+)?(?:a\s+)?(?:6[\-\s]?digit\s+)?(?:transaction\s+)?otp\b",
    r"\bplease\s+(?:share|enter|provide|tell(?:\s+me)?)\s+the\s+(?:6[\-\s]?digit\s+)?(?:transaction\s+)?otp\b",
    r"\bshare\s+the\s+(?:6[\-\s]?digit\s+)?otp\b",
    r"ट्रांज़ैक्शन\s*otp",
    r"ट्रांजेक्शन\s*otp",
    r"otp\s*भेज\s*दिया",
    r"otp\s*bhej\s*diya",
    r"otp\s*पाठवला",
    r"otp\s*મોકલ્યો",
    r"कृपया.*otp\s*(?:बताइए|बताएं|दें|सांगा|જણાવો)",
)


def _claims_otp_staged_or_requests_tx_otp(text: str) -> bool:
    """Detect whether an assistant reply claims an action is staged or asks for a transaction OTP."""
    low = (text or "").lower()
    if not low:
        return False
    # Ignore pure negations emitted by our own safe replacement message
    if "not staged any action" in low or "कोई अनुरोध शुरू नहीं किया" in low or "koi action stage nahi kiya" in low:
        return False
    return any(re.search(pat, low, re.IGNORECASE) for pat in _FAKE_TX_OTP_PATTERNS)


def _block_fake_otp_reply(
    reply_text: str,
    guard: SessionGuard,
    lang_code: str,
    lang_label: str,
) -> tuple[str, bool]:
    """Post-LLM guardrail: never allow asking for a transaction OTP when pending_tx_action is None."""
    if (
        guard.pending_tx_action is not None
        or guard.state in {SessionState.ASK_OTP, SessionState.OTP_SENT}
    ):
        return reply_text, False
    if not _claims_otp_staged_or_requests_tx_otp(reply_text):
        return reply_text, False
    print(
        f"[FAKE_OTP_BLOCKED] session={guard.session_id} state={guard.state.value} "
        f"blocked_reply={reply_text[:180]!r}",
        flush=True,
    )
    if lang_label == "Hindi":
        safe = "मैंने अभी कोई अनुरोध शुरू नहीं किया है और न ही कोई ट्रांज़ैक्शन OTP भेजा है। कृपया बताइए आप किस खाते या सेवा के लिए आगे बढ़ना चाहते हैं?"
    elif lang_label == "Hinglish":
        safe = "Maine abhi koi action stage nahi kiya hai aur koi Transaction OTP nahi bheja hai. Kripya bataiye aap kis specific account ya service ke liye proceed karna chahte hain."
    elif lang_code == "mr-IN" or lang_label == "Marathi":
        safe = "मी अजून कोणतीही प्रक्रिया सुरू केलेली नाही आणि कोणताही OTP पाठवलेला नाही. कृपया कोणत्या खात्यासाठी किंवा सेवेसाठी पुढे जायचे ते सांगा."
    elif lang_code == "gu-IN" or lang_label == "Gujarati":
        safe = "મેં હજુ સુધી કોઈ પ્રક્રિયા શરૂ કરી નથી કે કોઈ OTP મોકલ્યો નથી. કૃપા કરીને જણાવો કે તમે કયા ખાતા અથવા સેવા માટે આગળ વધવા માંગો છો."
    else:
        safe = "I have not staged any action or sent a Transaction OTP yet. Please let me know which specific account or action you would like to proceed with."
    return safe, True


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
        raw_ident = str(args.get("identifier", "")).strip()
        norm_cif = normalize_cif_id(raw_ident)
        digits_ident = re.sub(r"\D", "", raw_ident)
        with _db_conn() as conn:
            row = conn.execute(
                'SELECT "CIF ID", "Customer Name", "Mobile No" FROM customer_master WHERE "CIF ID" = ? OR "CIF ID" = ? OR "Mobile No" = ?',
                (raw_ident, norm_cif, digits_ident or raw_ident),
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

    if name == "get_fd_rate":
        raw_td = args.get("tenure_days", 0)
        days_int = parse_fd_tenure_to_days(str(raw_td)) if isinstance(raw_td, str) and not raw_td.strip().isdigit() else int(float(raw_td or 0))
        return json.dumps(get_fd_rate(int(days_int or 0), bool(args.get("is_senior", False))))

    if name in {
        "freeze_account", "unblock_account", "unblock_card", "replace_card",
        "update_card_controls", "book_fixed_deposit", "renew_fixed_deposit",
        "close_fixed_deposit", "transfer_funds", "stop_cheque", "request_cheque_book",
    }:
        norm_args = dict(args or {})
        for amt_key in ("amount", "additional_amount", "fee", "daily_limit"):
            if amt_key in norm_args and norm_args[amt_key] is not None:
                norm_args[amt_key] = parse_indian_amount(norm_args[amt_key])
        for bool_key in ("enabled", "auto_renew"):
            if bool_key in norm_args and norm_args[bool_key] is not None:
                norm_args[bool_key] = _coerce_bool(norm_args[bool_key])
        if name in {"book_fixed_deposit", "renew_fixed_deposit"}:
            # Always anchor tenure_days to explicit tenure stated by caller (e.g. '6 months' -> 182 days -> 5.25%) so LLM never hallucinates dates
            explicit_days = parse_fd_tenure_to_days(guard.latest_user_text or "")
            if explicit_days is not None:
                norm_args["tenure_days"] = explicit_days
            elif "tenure_days" in norm_args:
                raw_td = norm_args.get("tenure_days")
                if name == "book_fixed_deposit":
                    # Never default missing/invalid tenure to 365 days for new FD booking
                    if raw_td is None or str(raw_td).strip() in ("", "0", "None"):
                        norm_args.pop("tenure_days", None)
                    elif isinstance(raw_td, str) and not raw_td.strip().isdigit():
                        parsed_td = parse_fd_tenure_to_days(raw_td)
                        if parsed_td is not None:
                            norm_args["tenure_days"] = parsed_td
                        else:
                            norm_args.pop("tenure_days", None)
                    else:
                        parsed_td = int(parse_indian_amount(raw_td) or 0)
                        if parsed_td > 0:
                            norm_args["tenure_days"] = parsed_td
                        else:
                            norm_args.pop("tenure_days", None)
                else:
                    if isinstance(raw_td, str) and not raw_td.strip().isdigit():
                        norm_args["tenure_days"] = parse_fd_tenure_to_days(raw_td) or 365
                    elif raw_td is not None:
                        norm_args["tenure_days"] = int(parse_indian_amount(raw_td) or 365)
            if name == "book_fixed_deposit":
                norm_args.setdefault("lang_code", guard.preferred_language)
                norm_args.setdefault("lang_label", guard.preferred_language_label)
        if name == "freeze_account":
            raw_acc = str(norm_args.get("account_no") or "").strip()
            user_low = (guard.latest_user_text or "").lower()
            ctx_low = f"{raw_acc} {user_low}".lower()
            user_has_4digits = bool(re.search(r"\b\d{4}\b", user_low))
            if not user_has_4digits and ("salary" in user_low or "सैलरी" in user_low):
                norm_args["account_no"] = "salary"
            elif not user_has_4digits and ("royale" in user_low or "रॉयल" in user_low):
                norm_args["account_no"] = "royale"
            elif not re.search(r"\d{4}", raw_acc) or raw_acc.lower() in {"xxxx", "unknown", "account", "salary"}:
                if "salary" in ctx_low or "सैलरी" in ctx_low:
                    norm_args["account_no"] = "salary"
                elif "royale" in ctx_low or "रॉयल" in ctx_low:
                    norm_args["account_no"] = "royale"
        res = guard.initiate_banking_action(name, norm_args)
        pending_events.append(_guard_event(guard))
        return json.dumps(res, ensure_ascii=False)

    if name == "confirm_transaction_otp":
        res = guard.confirm_transaction_otp(str(args.get("otp", "")))
        if res.get("status") == "COMMITTED":
            pending_events.append({"event": "db_update", "action": res.get("action"), "reference_id": res.get("reference_id")})
        pending_events.append(_guard_event(guard))
        return json.dumps(res)

    if name == "get_mini_statement":
        return json.dumps(guard.get_mini_statement(str(args.get("account_no", "")), int(args.get("limit", 5))))

    if name == "raise_fraud_dispute":
        res = guard.raise_fraud_dispute(
            str(args.get("card_or_account", "")),
            float(args.get("amount", 0.0) or 0.0),
            str(args.get("description", "")),
        )
        pending_events.append(_guard_event(guard))
        return json.dumps(res)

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

    async def _deliver_async_tts_and_metrics(
        reply_text_val: str,
        tts_lang_val: str,
        lang_label_val: str,
        turn_num_val: int,
        t_start: float,
        stt_v: float,
        rag_v: float,
        llm_v: float,
        db_v: float,
        ttfr_v: float,
        intent_val: str,
        outcome_val: str,
        unresolved_v: int,
        skip_tts_flag: bool = False,
        closing_reason: str | None = None,
    ) -> None:
        tts_v = 0.0
        first_tts_v = 0.0
        try:
            if not skip_tts_flag and reply_text_val:
                t_tts0 = time.perf_counter()
                clean_tts_txt = _clean_for_tts(reply_text_val)
                parts = _split_sentences_for_tts(clean_tts_txt[:500]) if len(clean_tts_txt) > 130 else [clean_tts_txt[:500]]
                if len(parts) > 2:
                    parts = [parts[0], " ".join(parts[1:])]
                if len(parts) > 1 and _synthesize_tts is _ORIG_SYNTHESIZE_TTS:
                    clip_tasks = [asyncio.create_task(_synthesize_single_tts_clip(p, tts_lang_val)) for p in parts]
                    for idx, task in enumerate(clip_tasks):
                        clip_res = await task
                        elapsed_tts = (time.perf_counter() - t_tts0) * 1000.0
                        if idx == 0:
                            first_tts_v = elapsed_tts
                        tts_v = elapsed_tts
                        total_v = (time.perf_counter() - t_start) * 1000.0
                        await websocket.send_json({
                            "event": "tts_audio",
                            "role": "assistant",
                            "text": parts[idx],
                            "language": lang_label_val,
                            "format": clip_res.get("format"),
                            "audio_base64": clip_res.get("audio_base64"),
                            "audio_clips": clip_res.get("audio_clips") or [],
                            "is_stream_chunk": True,
                            "chunk_index": idx,
                            "is_last_chunk": idx == len(clip_tasks) - 1,
                            "latency": {
                                "stt_ms": round(stt_v, 2),
                                "rag_ms": round(rag_v, 2),
                                "llm_ms": round(llm_v, 2),
                                "db_ms": round(db_v, 2),
                                "tts_ms": round(first_tts_v if idx == 0 else tts_v, 2),
                                "ttfr_ms": round(ttfr_v, 2),
                                "total_turn_ms": round(total_v, 2),
                            },
                        })
                else:
                    tts_payload = await _synthesize_tts(reply_text_val, tts_lang_val)
                    tts_v = (time.perf_counter() - t_tts0) * 1000.0
                    first_tts_v = tts_v
                    total_v = (time.perf_counter() - t_start) * 1000.0
                    await websocket.send_json({
                        "event": "tts_audio",
                        "role": "assistant",
                        "text": reply_text_val,
                        "language": lang_label_val,
                        "format": tts_payload.get("format"),
                        "audio_base64": tts_payload.get("audio_base64"),
                        "audio_clips": tts_payload.get("audio_clips") or [],
                        "latency": {
                            "stt_ms": round(stt_v, 2),
                            "rag_ms": round(rag_v, 2),
                            "llm_ms": round(llm_v, 2),
                            "db_ms": round(db_v, 2),
                            "tts_ms": round(tts_v, 2),
                            "ttfr_ms": round(ttfr_v, 2),
                            "total_turn_ms": round(total_v, 2),
                        },
                    })
                total_v = (time.perf_counter() - t_start) * 1000.0
                print(
                    f"[TIMING] stt={stt_v:.0f}ms rag={rag_v:.0f}ms llm={llm_v:.0f}ms "
                    f"tts={first_tts_v:.0f}ms total={total_v:.0f}ms (ttfr={ttfr_v:.0f}ms, full_tts={tts_v:.0f}ms)",
                    flush=True,
                )
            else:
                total_v = (time.perf_counter() - t_start) * 1000.0
                print(
                    f"[TIMING] stt={stt_v:.0f}ms rag={rag_v:.0f}ms llm={llm_v:.0f}ms "
                    f"tts=0ms total={total_v:.0f}ms (ttfr={ttfr_v:.0f}ms, tts_skipped={skip_tts_flag})",
                    flush=True,
                )

            if turn_num_val > 0:
                await asyncio.to_thread(
                    log_turn_metric,
                    session_id=session_id,
                    turn_number=turn_num_val,
                    language=lang_label_val,
                    intent=intent_val,
                    auth_state=guard.state.value,
                    stt_ms=stt_v,
                    rag_ms=rag_v,
                    llm_ms=llm_v,
                    db_ms=db_v,
                    tts_ms=tts_v,
                    ttfr_ms=ttfr_v,
                    total_turn_ms=(time.perf_counter() - t_start) * 1000.0,
                    outcome=outcome_val,
                    unresolved_flag=unresolved_v,
                )

            if closing_reason:
                await websocket.send_json({"type": "call_ended", "event": "call_ended", "reason": closing_reason})
            else:
                await websocket.send_json({"event": "turn_complete"})
        except asyncio.CancelledError:
            return
        except Exception as async_tts_exc:
            print(f"[ASYNC TTS WARN] {async_tts_exc}")

    async def _send_call_closing(
        bye_text: str,
        reason: str,
        tts_lang: str,
        lang_label: str,
        stage: int | None = None,
        skip_tts_flag: bool = False,
        t_start: float | None = None,
        stt_v: float = 0.0,
    ) -> None:
        nonlocal tts_task
        ACTIVE_SESSIONS.pop(session_id, None)
        guard.awaiting_closing_response = False
        messages.append({"role": "assistant", "content": bye_text})
        t_ref = t_start or time.perf_counter()
        ttfr_v = (time.perf_counter() - t_ref) * 1000.0
        payload: dict[str, Any] = {
            "event": "transcript",
            "role": "assistant",
            "text": bye_text,
            "language": lang_label,
            "has_pending_tts": not skip_tts_flag,
        }
        if stage is not None:
            payload["inactivity_stage"] = stage
        await websocket.send_json(payload)
        await asyncio.gather(
            asyncio.to_thread(log_chat_transcript, session_id, "assistant", bye_text, lang_label),
            asyncio.to_thread(
                upsert_call_session,
                session_id=session_id,
                guard_state=guard.state.value,
                cif_id=guard.cif_id,
                language=lang_label,
                ended=True,
            ),
        )
        if tts_task and not tts_task.done():
            tts_task.cancel()
        tts_task = asyncio.create_task(
            _deliver_async_tts_and_metrics(
                reply_text_val=bye_text,
                tts_lang_val=tts_lang,
                lang_label_val=lang_label,
                turn_num_val=0,
                t_start=t_ref,
                stt_v=stt_v,
                rag_v=0.0,
                llm_v=0.0,
                db_v=0.0,
                ttfr_v=ttfr_v,
                intent_val=reason,
                outcome_val="resolved",
                unresolved_v=0,
                skip_tts_flag=skip_tts_flag,
                closing_reason=reason,
            )
        )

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
                t_inact = time.perf_counter()
                inactivity_warned = True
                guard.awaiting_closing_response = True
                active_code = guard.preferred_language if guard.language_locked else session_lang_code
                active_label = guard.preferred_language_label if guard.language_locked else session_lang_label
                check_text = _inactivity_checkin_reply(active_code, active_label)
                check_tts_lang = active_code if active_code in {"hi-IN", "gu-IN", "mr-IN"} else "en-IN"
                skip_tts_flag = bool(raw.get("skip_tts", False))
                messages.append({"role": "assistant", "content": check_text})
                await websocket.send_json({
                    "event": "transcript",
                    "role": "assistant",
                    "text": check_text,
                    "language": active_label,
                    "has_pending_tts": not skip_tts_flag,
                    "inactivity_stage": 1,
                })
                await asyncio.to_thread(log_chat_transcript, session_id, "assistant", check_text, active_label)
                if tts_task and not tts_task.done():
                    tts_task.cancel()
                tts_task = asyncio.create_task(
                    _deliver_async_tts_and_metrics(
                        reply_text_val=check_text,
                        tts_lang_val=check_tts_lang,
                        lang_label_val=active_label,
                        turn_num_val=0,
                        t_start=t_inact,
                        stt_v=0.0,
                        rag_v=0.0,
                        llm_v=0.0,
                        db_v=0.0,
                        ttfr_v=(time.perf_counter() - t_inact) * 1000.0,
                        intent_val="inactivity_checkin",
                        outcome_val="resolved",
                        unresolved_v=0,
                        skip_tts_flag=skip_tts_flag,
                    )
                )
                continue

            if msg_type in {"inactivity_timeout", "inactivity_goodbye"}:
                active_code = guard.preferred_language if guard.language_locked else session_lang_code
                active_label = guard.preferred_language_label if guard.language_locked else session_lang_label
                bye_text = _inactivity_timeout_reply(active_code, active_label)
                bye_tts_lang = active_code if active_code in {"hi-IN", "gu-IN", "mr-IN"} else "en-IN"
                await _send_call_closing(
                    bye_text, "inactivity_timeout", bye_tts_lang, active_label, stage=2, skip_tts_flag=bool(raw.get("skip_tts", False))
                )
                continue

            turn_tts_spawned = False
            try:
                t_turn_start = time.perf_counter()
                if tts_task and not tts_task.done():
                    tts_task.cancel()
                stt_ms = 0.0
                rag_ms = 0.0
                llm_ms = 0.0
                db_ms = 0.0
                tts_ms = 0.0
                turn_outcome = "resolved"
                skip_tts_turn = bool(raw.get("skip_tts", False))
                user_text = ""
                stt_lang = None
                if msg_type == "text":
                    user_text = str(raw.get("text", "")).strip()
                elif msg_type == "audio":
                    audio_b64 = raw.get("audio_base64", "")
                    audio_mime = raw.get("mime_type", "audio/webm")
                    raw_bytes, audio_reason = _validate_incoming_audio(audio_b64, audio_mime, min_bytes=3072)
                    if raw_bytes is None:
                        print(f"[AUDIO DROP] session={session_id} reason={audio_reason}", flush=True)
                        continue
                    audio_turn_index += 1

                    async def _safe_save_recording() -> None:
                        try:
                            await asyncio.to_thread(save_call_recording, session_id, audio_turn_index, raw_bytes, audio_mime)
                        except Exception as rec_exc:
                            print(f"[RECORDING SAVE WARN] {rec_exc}", flush=True)

                    t_stt = time.perf_counter()
                    _, (user_text, stt_lang) = await asyncio.gather(
                        _safe_save_recording(),
                        _transcribe_stt(
                            audio_b64,
                            audio_mime,
                            guard=guard,
                            predecoded_bytes=raw_bytes,
                            session_lang_code=session_lang_code,
                            session_lang_label=session_lang_label,
                            session_lang_locked=session_lang_locked,
                        ),
                    )
                    stt_ms = (time.perf_counter() - t_stt) * 1000.0
                    if not (user_text or "").strip():
                        # Silently ignore empty/400/error STT frames without firing _technical_error_fallback()
                        continue

                if msg_type == "text" and not user_text:
                    continue

                raw_user_text = normalize_stt_transcript(normalize_spoken_digits(user_text))
                unclear_status, unclear_reply = _handle_unclear_turn(
                    guard, raw_user_text, session_lang_code, session_lang_label
                )
                if unclear_status == "RETRY":
                    if raw_user_text:
                        await websocket.send_json({"event": "transcript", "role": "user", "text": redact_sensitive_text(raw_user_text)})
                        await asyncio.to_thread(log_chat_transcript, session_id, "user", redact_sensitive_text(raw_user_text), session_lang_label)
                    retry_tts_lang = session_lang_code if session_lang_code in {"hi-IN", "gu-IN", "mr-IN"} else "en-IN"
                    messages.append({"role": "assistant", "content": unclear_reply})
                    ttfr_retry = (time.perf_counter() - t_turn_start) * 1000.0
                    await websocket.send_json({
                        "event": "transcript",
                        "role": "assistant",
                        "text": unclear_reply,
                        "language": session_lang_label,
                        "has_pending_tts": not skip_tts_turn,
                        "latency": {
                            "stt_ms": round(stt_ms, 2),
                            "rag_ms": 0.0,
                            "llm_ms": 0.0,
                            "db_ms": 0.0,
                            "tts_ms": 0.0,
                            "ttfr_ms": round(ttfr_retry, 2),
                            "total_turn_ms": round(ttfr_retry, 2),
                        },
                    })
                    await asyncio.to_thread(log_chat_transcript, session_id, "assistant", unclear_reply, session_lang_label)
                    tts_task = asyncio.create_task(
                        _deliver_async_tts_and_metrics(
                            reply_text_val=unclear_reply,
                            tts_lang_val=retry_tts_lang,
                            lang_label_val=session_lang_label,
                            turn_num_val=0,
                            t_start=t_turn_start,
                            stt_v=stt_ms,
                            rag_v=0.0,
                            llm_v=0.0,
                            db_v=0.0,
                            ttfr_v=ttfr_retry,
                            intent_val="unclear_retry",
                            outcome_val="clarification_needed",
                            unresolved_v=0,
                            skip_tts_flag=skip_tts_turn,
                        )
                    )
                    turn_tts_spawned = True
                    continue
                if unclear_status == "END_POOR_AUDIO":
                    if raw_user_text:
                        await websocket.send_json({"event": "transcript", "role": "user", "text": redact_sensitive_text(raw_user_text)})
                        await asyncio.to_thread(log_chat_transcript, session_id, "user", redact_sensitive_text(raw_user_text), session_lang_label)
                    end_tts_lang = session_lang_code if session_lang_code in {"hi-IN", "gu-IN", "mr-IN"} else "en-IN"
                    await _send_call_closing(
                        unclear_reply, "poor_audio_quality", end_tts_lang, session_lang_label,
                        skip_tts_flag=skip_tts_turn, t_start=t_turn_start, stt_v=stt_ms
                    )
                    turn_tts_spawned = True
                    continue

                turn_number += 1
                user_text = raw_user_text
                guard.latest_user_text = user_text
                turn_lang_code, turn_lang_label, session_lang_locked = _resolve_sticky_language(
                    raw_user_text, stt_lang, session_lang_code, session_lang_label, session_lang_locked, guard=guard
                )
                session_lang_code, session_lang_label = turn_lang_code, turn_lang_label
                redacted_user_text = redact_sensitive_text(
                    raw_user_text,
                    mask_standalone_otp=(
                        guard.state in {SessionState.ASK_OTP, SessionState.OTP_SENT}
                        or guard.pending_tx_action is not None
                    ),
                )
                await websocket.send_json({"event": "transcript", "role": "user", "text": redacted_user_text})
                await asyncio.to_thread(log_chat_transcript, session_id, "user", redacted_user_text, turn_lang_label)
                messages.append({"role": "user", "content": redacted_user_text})

                public_tools = [t for t in TOOLS if t["function"]["name"] in {"search_knowledge_base", "get_fd_rate", "escalate_to_human"}]
                recent_ctx_txt = " ".join(
                    str(m.get("content") or "")
                    for m in messages[-4:]
                    if m.get("role") in {"user", "assistant"} and isinstance(m.get("content"), str)
                )
                turn_tools = _select_tools_for_turn(f"{recent_ctx_txt} {user_text}", guard, TOOLS)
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

                # Defensive check: never reply in Gujarati when session language is Hindi and STT mis-transcribed Gujarati script
                if (not escalation_gate_handled) and _is_unexpected_gujarati_in_hindi_mode(raw_user_text, turn_lang_label, guard):
                    guard._audit("STT_SCRIPT_MISMATCH_HI", "Mis-transcribed Gujarati script ignored while locked to Hindi")
                    use_tools = False
                    escalation_gate_handled = True
                    skip_groq_reply = True
                    deterministic_fallback = _hindi_repeat_reply()

                if (not escalation_gate_handled) and guard.is_goodbye_intent(user_text):
                    inactivity_warned = False
                    guard._audit("USER_GOODBYE", "Caller ended conversation naturally")
                    bye_text = _natural_goodbye_reply(turn_lang_code, turn_lang_label)
                    bye_tts_lang = turn_lang_code if turn_lang_code in {"hi-IN", "gu-IN", "mr-IN"} else "en-IN"
                    await _send_call_closing(
                        bye_text, "user_goodbye", bye_tts_lang, turn_lang_label,
                        skip_tts_flag=skip_tts_turn, t_start=t_turn_start, stt_v=stt_ms
                    )
                    turn_tts_spawned = True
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

                # Deterministic Loan Rates & Processing Fee lookup (loan_rates_structured.json) — zero LLM guessing
                if (not skip_groq_reply) and is_loan_rate_query(user_text):
                    use_tools = False
                    skip_groq_reply = True
                    deterministic_fallback = format_loan_rates_reply(user_text, turn_lang_code, turn_lang_label)

                # Guard against calling Groq/RAG unnecessarily on new FD slot-filling turns when authenticated
                _fd_draft_active = guard.can_lookup_personal_data() and guard.pending_tx_action is None and guard.pending_fd is not None
                _fd_cancel_hit = _fd_draft_active and is_fd_cancel_intent(user_text)
                _fd_unrelated_tx_hit = _fd_draft_active and (
                    is_account_freeze_request(user_text)
                    or bool(re.search(r"\bunblock\b|\bअनब्लॉक\b|\bअनलॉक\b|\bunlock\b|\btransfer\b|\bट्रांसफर\b|\bblock\s+(?:my\s+)?card\b|\bclose\s+(?:my\s+)?fd\b|\brenew\s+(?:my\s+)?fd\b|\bstop\s+cheque\b", low_user))
                )
                _fd_slot_hit = False
                if guard.can_lookup_personal_data() and guard.pending_tx_action is None and not skip_groq_reply and not _fd_unrelated_tx_hit and not _fd_cancel_hit:
                    if is_new_fd_booking_intent(user_text):
                        _fd_slot_hit = True
                    elif _fd_draft_active and not is_fd_scheme_question(user_text):
                        _fd_has_yes = bool(guard.pending_fd and guard.pending_fd.get("suggested_account_id")) and SessionGuard.match_transfer_confirm_reply(user_text) == "YES"
                        _fd_slot_hit = (
                            extract_fd_tenure(user_text) is not None
                            or extract_fd_amount(user_text) is not None
                            or extract_fd_account_ref(user_text) is not None
                            or _fd_has_yes
                        )

                # Proactive KB retrieval only when turn is NOT a trivial confirmation / auth / OTP / phone / CIF input
                fd_rate_prefetched = False
                if not _is_trivial_non_rag_turn(user_text, guard, skip_groq_reply):
                    t_rag = time.perf_counter()
                    kb_hit = await asyncio.to_thread(search_kb_files, user_text)
                    rag_ms = (time.perf_counter() - t_rag) * 1000.0
                    if kb_hit.get("results"):
                        formatted_kb = _format_kb_excerpts(kb_hit)
                        turn_directives.append({
                            "role": "system",
                            "content": f"Relevant official AU Bank KB excerpts from data/kb_clean/:\n\n{formatted_kb}",
                        })
                    if any(k in user_text.lower() for k in ("fd", "fixed deposit", "term deposit", "एफडी")):
                        fd_days = parse_fd_tenure_to_days(user_text)
                        if fd_days is not None:
                            is_sr = any(k in user_text.lower() for k in ("senior", "वरिष्ठ", "वरिष्ठ नागरिक", "સિનિયર", "जेष्ठ"))
                            fd_exact = get_fd_rate(fd_days, is_senior=is_sr)
                            fd_rate_prefetched = True
                            turn_directives.append({
                                "role": "system",
                                "content": (
                                    f"Deterministic get_fd_rate({fd_days}, is_senior={is_sr}) result: "
                                    f"{json.dumps(fd_exact, ensure_ascii=False)}. Use this exact matched_slab and rate_percent directly without re-calling get_fd_rate."
                                ),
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
                wants_otp_instead = any(p in low_user for p in (
                    "send otp", "via otp", "use otp", "otp instead", "otp bhejo", "otp bhej", "otp भेजो", "otp भेजें", "otp भेज दो",
                    "send me otp", "send the otp", "yes", "haan", "han", "ok", "okay", "हाँ", "हां", "હા", "હો",
                ))

                if escalation_gate_handled:
                    pass
                elif guard.state == SessionState.UNVERIFIED:
                    if SessionGuard.is_general_product_query(user_text):
                        turn_tools = public_tools
                        if fd_rate_prefetched or rag_ms > 0:
                            # KB & deterministic rate already retrieved above — skip redundant tool calls on pure KB Q&A
                            use_tools = False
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
                            skip_groq_reply = True
                            deterministic_fallback = (
                                "धन्यवाद। कृपया अपना CIF नंबर बताइए।"
                                if turn_lang_label == "Hindi"
                                else (
                                    "Dhanyavaad. Kripya apna CIF ID batayein."
                                    if turn_lang_code == "hi-IN"
                                    else "Thank you. Could you please share your CIF ID?"
                                )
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
                                    "कृपया अपना पंजीकृत 10 अंकों का मोबाइल नंबर बताइए।"
                                    if turn_lang_label == "Hindi"
                                    else (
                                        "Kripya apna registered 10-digit mobile number batayein."
                                        if turn_lang_code == "hi-IN"
                                        else "Could you please share your registered 10-digit mobile number?"
                                    )
                                )
                                skip_groq_reply = True
                                turn_directives.append({
                                    "role": "system",
                                    "content": "Session is in ASK_MOBILE state. Ask ONLY for the customer's registered 10-digit mobile number. Do NOT mention CIF ID or OTP yet, and do NOT call any tools.",
                                })

                elif guard.state == SessionState.ASK_MOBILE:
                    if SessionGuard.is_general_product_query(user_text):
                        turn_tools = public_tools
                        if fd_rate_prefetched or rag_ms > 0:
                            # KB & deterministic rate already retrieved above — skip redundant tool calls on pure KB Q&A
                            use_tools = False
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
                            skip_groq_reply = True
                            deterministic_fallback = (
                                "धन्यवाद। कृपया अपना CIF नंबर बताइए।"
                                if turn_lang_label == "Hindi"
                                else (
                                    "Dhanyavaad. Kripya apna CIF ID batayein."
                                    if turn_lang_code == "hi-IN"
                                    else "Thank you. Could you please provide your CIF ID?"
                                )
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
                            fds_list = scoped_ctx.get("fds") or []
                            q_low = (guard.pending_account_query or "").lower()
                            if fds_list and any(k in q_low for k in ("fd", "fixed deposit", "एफडी", "deposit")):
                                f0 = fds_list[0]
                                deterministic_fallback = (
                                    f"धन्यवाद, {first_name}। आपकी फिक्स्ड डिपॉज़िट {f0.get('fd_id')} ₹{float(f0.get('principal') or 0):,.0f} ({f0.get('interest_rate')}% p.a.) अभी {f0.get('status')} है और {f0.get('maturity_date')} को मैच्योर होगी।"
                                    if turn_lang_label == "Hindi"
                                    else f"Thank you for verifying, {first_name}. Yes, your Fixed Deposit {f0.get('fd_id')} of ₹{float(f0.get('principal') or 0):,.0f} at {f0.get('interest_rate')}% p.a. is {f0.get('status')}, maturing on {f0.get('maturity_date')}."
                                )
                            elif accts and not any(k in q_low for k in ("freeze", "फ्रीज", "फ्रीज़")):
                                deterministic_fallback = (
                                    f"धन्यवाद, {first_name}। आपके {accts[0].get('type', 'Savings Account')} ({accts[0].get('account_masked', '****')}) में बैलेंस ₹{float(accts[0].get('balance') or 0):,.0f} है।"
                                    if turn_lang_label == "Hindi"
                                    else f"Thank you for verifying, {first_name}. Your {accts[0].get('type', 'Savings Account')} ending in {accts[0].get('account_masked', '****')} has a balance of ₹{float(accts[0].get('balance') or 0):,.0f}."
                                )
                            else:
                                deterministic_fallback = _post_auth_greeting(first_name, turn_lang_code, turn_lang_label)
                            skip_groq_reply = True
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
                    (guard.state in {SessionState.ASK_OTP, SessionState.OTP_SENT} or guard.pending_tx_action is not None)
                    and otp_match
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
                    if guard.pending_tx_action is not None and otp_match:
                        tx_res = guard.confirm_transaction_otp(raw_user_text)
                        if tx_res.get("status") == "COMMITTED":
                            pending_events.append({"event": "db_update", "action": tx_res.get("action"), "reference_id": tx_res.get("reference_id")})
                        pending_events.append(_guard_event(guard))
                        use_tools = False
                        skip_groq_reply = True
                        deterministic_fallback = _format_tool_result_reply(tx_res, turn_lang_code, turn_lang_label) or str(tx_res.get("message") or "Transaction OTP could not be verified.")
                        turn_directives.append({
                            "role": "system",
                            "content": (
                                f"Transaction OTP already verified and executed in Python: {json.dumps(tx_res, ensure_ascii=False)}. "
                                f"Reply concisely in {turn_lang_label} with the outcome, reference ID, and updated balance without calling any tools."
                            ),
                        })
                    elif guard.pending_tx_action is None and is_simple_balance_or_fd_query(user_text):
                        # Zero-LLM deterministic SQLite live balance & active FD readback
                        pending_events.append(_guard_event(guard))
                        use_tools = False
                        skip_groq_reply = True
                        deterministic_fallback = format_balance_fd_readback(guard, user_text, turn_lang_code, turn_lang_label)
                    elif guard.pending_tx_action is None and guard.pending_fd is not None and is_fd_cancel_intent(user_text):
                        guard.clear_pending_fd()
                        pending_events.append(_guard_event(guard))
                        use_tools = False
                        skip_groq_reply = True
                        deterministic_fallback = (
                            "ठीक है, मैंने FD बुकिंग की प्रक्रिया रद्द कर दी है। क्या मैं आपकी किसी और चीज़ में मदद कर सकती हूँ?"
                            if turn_lang_label == "Hindi"
                            else "Theek hai, maine FD booking request cancel kar di hai. Kya main aapki kisi aur cheez mein madad kar sakti hoon?"
                            if turn_lang_label == "Hinglish"
                            else "Okay, I have cancelled your Fixed Deposit booking request. How else can I help you?"
                        )
                    elif guard.pending_tx_action is None and guard.pending_fd is not None and is_fd_scheme_question(user_text) and not (is_new_fd_booking_intent(user_text) and extract_fd_tenure(user_text) is not None):
                        # Preserve guard.pending_fd (including amount) across intermediate FD scheme/rate Q&A turns
                        pending_events.append(_guard_event(guard))
                        use_tools = False
                        skip_groq_reply = True
                        deterministic_fallback = format_fd_schemes_reply(guard, turn_lang_code, turn_lang_label)
                    elif guard.pending_tx_action is None and _fd_slot_hit:
                        # Deterministic conversational slot-filling for new FD booking (no implicit defaults)
                        fd_res = resolve_fd_booking_turn(guard, user_text, turn_lang_code, turn_lang_label)
                        pending_events.append(_guard_event(guard))
                        use_tools = False
                        skip_groq_reply = True
                        deterministic_fallback = _format_tool_result_reply(
                            fd_res.get("tool_result") or {},
                            turn_lang_code,
                            turn_lang_label,
                        ) or str((fd_res.get("tool_result") or {}).get("message") or "")
                    elif guard.pending_tx_action is None and is_account_freeze_request(user_text):
                        guard.clear_pending_fd()
                        # Deterministic live SQLite ACTIVE account disambiguation / single-account freeze staging
                        frz_res = resolve_account_freeze_turn(guard, user_text, turn_lang_code, turn_lang_label)
                        pending_events.append(_guard_event(guard))
                        use_tools = False
                        skip_groq_reply = True
                        if frz_res.get("status") == "PENDING_TRANSACTION_OTP":
                            deterministic_fallback = _format_tool_result_reply(
                                frz_res.get("tool_result") or {},
                                turn_lang_code,
                                turn_lang_label,
                            )
                        else:
                            deterministic_fallback = str(frz_res.get("reply") or "")
                    elif guard.pending_tx_action is None and re.search(r"\bunblock\b|\bअनब्लॉक\b|\bअनलॉक\b|\bunlock\b", low_user) and re.search(r"\b(\d{4})\b", user_text):
                        guard.clear_pending_fd()
                        # Route explicit 4-digit unblock requests straight through Python guardrails & TX OTP staging (zero wrong-tool or missing-reason hallucinations)
                        target_4 = re.search(r"\b(\d{4})\b", user_text).group(1)
                        is_card_req = any(k in low_user for k in ("card", "debit", "credit", "कार्ड")) or target_4 in {"4455", "5566", "7788", "6712", "9999"}
                        tool_nm = "unblock_card" if is_card_req else "unblock_account"
                        tool_arg = {"card_last4": target_4} if is_card_req else {"account_no": target_4}
                        ub_res = guard.initiate_banking_action(tool_nm, tool_arg)
                        pending_events.append(_guard_event(guard))
                        use_tools = False
                        skip_groq_reply = True
                        deterministic_fallback = _format_tool_result_reply(ub_res, turn_lang_code, turn_lang_label) or str(ub_res.get("message") or "")
                    elif guard.pending_tx_action is None and re.fullmatch(r"[\d\s\-]{6}", user_text.strip()):
                        # Never let the LLM hallucinate a committed action on a standalone 6-digit OTP when no TX action is staged
                        pending_events.append(_guard_event(guard))
                        use_tools = False
                        skip_groq_reply = True
                        deterministic_fallback = (
                            "अभी किसी ट्रांज़ैक्शन के लिए OTP पेंडिंग नहीं है। कृपया पहले बताइए आप कौन सी सेवा करना चाहते हैं।"
                            if turn_lang_label == "Hindi"
                            else "There is no pending transaction awaiting an OTP right now. Please let me know which action you would like to perform first."
                        )
                    elif guard.pending_tx_action is not None and any(p in low_user for p in ("otp", "send otp", "otp bhejo", "otp भेजो", "otp भेजिए", "yes", "haan", "han", "हाँ", "हां", "go ahead")):
                        pending_events.append(_guard_event(guard))
                        use_tools = False
                        skip_groq_reply = True
                        deterministic_fallback = _format_tool_result_reply(
                            {
                                "status": "PENDING_TRANSACTION_OTP",
                                "action": guard.pending_tx_action.get("action"),
                                "summary": guard.pending_tx_action.get("summary") or "your request",
                                "meta": guard.pending_tx_action.get("meta"),
                            },
                            turn_lang_code,
                            turn_lang_label,
                        )
                    else:
                        if any(p in low_user for p in ("otp भेजिए", "otp bhejo", "send otp", "yes, go ahead", "go ahead")):
                            turn_directives.append({
                                "role": "system",
                                "content": (
                                    "The caller just confirmed proceeding and requested OTP. Immediately call the appropriate banking action tool "
                                    "(`freeze_account`, `book_fixed_deposit`, `unblock_card`, etc.) to stage the 6-digit Transaction OTP, then clearly state OTP has been sent."
                                ),
                            })
                        cust_meta = safe_fetch_customer(guard.cif_id or "", DB_PATH)
                        _, derived_sr = compute_is_senior(cust_meta.get("DOB")) if cust_meta else (None, False)
                        turn_directives.append({
                            "role": "system",
                            "content": (
                                "Customer is ALREADY AUTHENTICATED. NEVER ask for mobile number, CIF ID, or login OTP again. "
                                f"Pre-computed DOB senior status: is_senior={derived_sr}. Use this automatically for FD inquiries/bookings and NEVER ask whether they are a senior citizen. "
                                "Keep explicit verbal confirmation or Transaction OTP before executing state-changing/money-moving operations."
                            ),
                        })
                    active_ent = guard.update_entity_context(user_text)
                    resolved_ent = None if "cif" in user_text.lower() else resolve_customer_entity(guard.cif_id or "", user_text, "all", db_path=DB_PATH)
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
                    reply_text = ""
                    groq_async_client = _get_groq_async_client()
                    model_chain = [GROQ_MODEL, *GROQ_FALLBACK_MODELS]

                    async def _call_groq_model(model_name: str, msgs: list[dict[str, Any]], with_tools: bool) -> Any:
                        if groq_async_client is None:
                            raise RuntimeError("GROQ_API_KEY missing")
                        supports_reasoning = model_name.startswith("openai/gpt-oss")

                        async def _async_call(include_reasoning_opts: bool) -> Any:
                            kwargs: dict[str, Any] = {
                                "model": model_name,
                                "messages": msgs,
                                "max_tokens": 450,
                            }
                            if with_tools and turn_tools:
                                kwargs["tools"] = turn_tools
                                kwargs["tool_choice"] = "auto"
                            if include_reasoning_opts:
                                kwargs["reasoning_effort"] = "low"
                                kwargs["extra_body"] = {"include_reasoning": False}
                            return await asyncio.wait_for(
                                groq_async_client.chat.completions.create(**kwargs),
                                timeout=18.0,
                            )

                        try:
                            return await _async_call(supports_reasoning)
                        except Exception as opt_exc:
                            opt_err = str(opt_exc).lower()
                            if include_opt_err := any(k in opt_err for k in ("reasoning_effort", "include_reasoning", "unexpected keyword", "unrecognized", "extra_body")):
                                if include_opt_err:
                                    return await _async_call(False)
                            raise

                    trimmed_msgs = _build_trimmed_groq_messages(messages, guard, turn_directives, max_turns=6)
                    pending_history_commits: list[dict[str, Any]] = []
                    last_tool_result: dict[str, Any] | None = None
                    active_model = GROQ_MODEL
                    last_exc: Exception | None = None
                    tools_executed_this_turn = False

                    best_retry_wait: float | None = None
                    best_retry_model: str = GROQ_MODEL

                    for mdl_idx, candidate_model in enumerate(model_chain):
                        active_model = candidate_model
                        try:
                            if not tools_executed_this_turn:
                                resp = await _call_groq_model(candidate_model, trimmed_msgs, use_tools)
                                choice = resp.choices[0].message
                                if choice.tool_calls:
                                    # Build temp copy ONLY — never mutate session messages until all tool_call_ids have tool results
                                    parsed_calls: list[tuple[Any, dict[str, Any]]] = []
                                    for tc in choice.tool_calls:
                                        try:
                                            fn_args = json.loads(tc.function.arguments or "{}")
                                            if not isinstance(fn_args, dict):
                                                fn_args = {}
                                        except Exception as parse_exc:
                                            raise ValueError(f"tool_use_failed malformed arguments: {parse_exc}") from parse_exc
                                        parsed_calls.append((tc, fn_args))

                                    tc_msg = choice.model_dump(exclude_none=True)
                                    tool_reply_msgs: list[dict[str, Any]] = []
                                    for tc, fn_args in parsed_calls:
                                        t_db = time.perf_counter()
                                        try:
                                            result = await asyncio.to_thread(_execute_tool, tc.function.name, fn_args, guard, pending_events)
                                        except PermissionError as exc:
                                            result = json.dumps({"error": str(exc)})
                                        except Exception as tool_exc:
                                            print(f"[TOOL EXEC WARN] {tc.function.name}: {tool_exc}", flush=True)
                                            result = json.dumps({"status": "ERROR", "message": str(tool_exc)[:200]})
                                        db_ms += (time.perf_counter() - t_db) * 1000.0
                                        try:
                                            parsed_tr = json.loads(result)
                                            if isinstance(parsed_tr, dict):
                                                last_tool_result = parsed_tr
                                        except Exception:
                                            pass
                                        tool_reply_msgs.append({
                                            "role": "tool",
                                            "tool_call_id": tc.id,
                                            "content": result,
                                        })
                                    # Stage intact assistant(tool_calls) + matching tool responses strictly in pending_history_commits
                                    pending_history_commits = [tc_msg] + tool_reply_msgs
                                    tools_executed_this_turn = True
                                else:
                                    reply_text = choice.content or ""
                                    if reply_text:
                                        guard.last_error = None
                                        guard.reset_tech_errors()
                                        break

                            # If tools ran this turn, summarize tool results WITHOUT tools (trying fallback models if follow-up hits 400/429/5xx)
                            if tools_executed_this_turn:
                                followup_msgs = _build_trimmed_groq_messages(
                                    messages + pending_history_commits,
                                    guard,
                                    turn_directives + [{"role": "system", "content": "Summarize the tool results directly in 2-3 short spoken sentences without calling any tools."}],
                                    max_turns=6,
                                )
                                follow_up = await _call_groq_model(candidate_model, followup_msgs, False)
                                reply_text = follow_up.choices[0].message.content or ""
                                if reply_text:
                                    messages.extend(pending_history_commits)
                                    pending_history_commits = []
                                    guard.last_error = None
                                    guard.reset_tech_errors()
                                    break
                        except Exception as exc:
                            last_exc = exc
                            err_msg_low = str(exc).lower()
                            m_wait = re.search(r"try again in\s+(\d+(?:\.\d+)?)\s*s", err_msg_low)
                            if m_wait:
                                w_sec = float(m_wait.group(1))
                                if best_retry_wait is None or w_sec < best_retry_wait:
                                    best_retry_wait = w_sec
                                    best_retry_model = candidate_model
                            print(f"[GROQ/CALL ERROR] model={candidate_model} {type(exc).__name__}: {exc}\n{traceback.format_exc()}", flush=True)
                            guard.last_error = f"[{candidate_model}] {type(exc).__name__}: {str(exc)[:180]}"
                            guard._audit("ERROR", guard.last_error)
                            pending_events.append(_guard_event(guard))
                            # Continue to next fallback model in chain (e.g. qwen/qwen3.8-27b -> openai/gpt-oss-20b)
                            continue

                    # If all 3 models hit 429 TPM limit during a rapid burst and a reset is soon (<=12s), wait once & retry
                    if not reply_text and best_retry_wait is not None and best_retry_wait <= 12.0:
                        wait_for = min(best_retry_wait + 0.4, 12.5)
                        print(f"[GROQ TPM BACKOFF] All models rate-limited; waiting {wait_for:.1f}s for {best_retry_model}", flush=True)
                        await asyncio.sleep(wait_for)
                        try:
                            if tools_executed_this_turn:
                                retry_fu_msgs = _build_trimmed_groq_messages(
                                    messages + pending_history_commits,
                                    guard,
                                    turn_directives + [{"role": "system", "content": "Summarize the tool results directly in 2-3 short spoken sentences without calling any tools."}],
                                    max_turns=6,
                                )
                                retry_resp = await _call_groq_model(best_retry_model, retry_fu_msgs, False)
                                reply_text = retry_resp.choices[0].message.content or ""
                            else:
                                retry_resp = await _call_groq_model(best_retry_model, trimmed_msgs, use_tools)
                                r_choice = retry_resp.choices[0].message
                                if r_choice.tool_calls:
                                    tc_msg = r_choice.model_dump(exclude_none=True)
                                    tool_reply_msgs = []
                                    for tc in r_choice.tool_calls:
                                        try:
                                            fn_args = json.loads(tc.function.arguments or "{}")
                                            if not isinstance(fn_args, dict):
                                                fn_args = {}
                                        except Exception:
                                            fn_args = {}
                                        t_db = time.perf_counter()
                                        try:
                                            result = await asyncio.to_thread(_execute_tool, tc.function.name, fn_args, guard, pending_events)
                                        except Exception as tool_exc:
                                            result = json.dumps({"status": "ERROR", "message": str(tool_exc)[:200]})
                                        db_ms += (time.perf_counter() - t_db) * 1000.0
                                        try:
                                            parsed_tr = json.loads(result)
                                            if isinstance(parsed_tr, dict):
                                                last_tool_result = parsed_tr
                                        except Exception:
                                            pass
                                        tool_reply_msgs.append({"role": "tool", "tool_call_id": tc.id, "content": result})
                                    pending_history_commits = [tc_msg] + tool_reply_msgs
                                    tools_executed_this_turn = True
                                    reply_text = _format_tool_result_reply(last_tool_result or {}, turn_lang_code, turn_lang_label)
                                else:
                                    reply_text = r_choice.content or ""
                            if reply_text:
                                if pending_history_commits and tools_executed_this_turn:
                                    messages.extend(pending_history_commits)
                                    pending_history_commits = []
                                guard.last_error = None
                                guard.reset_tech_errors()
                                active_model = best_retry_model
                        except Exception as backoff_exc:
                            print(f"[GROQ TPM BACKOFF ERROR] {backoff_exc}", flush=True)

                    if not reply_text:
                        # Commit intact tool pair if tool itself succeeded cleanly even when LLM summary failed
                        if pending_history_commits and tools_executed_this_turn:
                            messages.extend(pending_history_commits)
                            pending_history_commits = []
                        if last_tool_result:
                            reply_text = _format_tool_result_reply(last_tool_result, turn_lang_code, turn_lang_label)
                        if not reply_text:
                            reply_text = deterministic_fallback or ""
                        if not reply_text:
                            turn_outcome = "error"
                            reply_text = _technical_error_fallback(guard, turn_lang_code, turn_lang_label)
                    elif last_exc is not None and active_model != GROQ_MODEL:
                        print(f"[GROQ FALLBACK OK] recovered using model={active_model}", flush=True)

                    # Zero-hallucination safety: ALWAYS render PENDING_TRANSACTION_OTP deterministically so no LLM fabricates an OTP or prematurely claims success
                    if last_tool_result and str(last_tool_result.get("status") or "").upper() == "PENDING_TRANSACTION_OTP":
                        reply_text = _format_tool_result_reply(last_tool_result, turn_lang_code, turn_lang_label)
                    elif last_tool_result and str(last_tool_result.get("status") or "").upper() == "REJECTED":
                        b_until = str(last_tool_result.get("blocked_until") or "")
                        if b_until and b_until not in (reply_text or "") and b_until[:4] not in (reply_text or ""):
                            reply_text = _format_tool_result_reply(last_tool_result, turn_lang_code, turn_lang_label)
                    llm_ms = max(0.0, (time.perf_counter() - t_llm_start) * 1000.0 - db_ms)

                reply_text = _enforce_consistent_script(reply_text, turn_lang_label)
                if turn_lang_label == "Hindi" and re.search(r"[\u0A80-\u0AFF]", reply_text or ""):
                    reply_text = _hindi_repeat_reply()
                reply_text, fake_otp_blocked = _block_fake_otp_reply(reply_text, guard, turn_lang_code, turn_lang_label)
                if fake_otp_blocked:
                    turn_outcome = "clarification_needed"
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

                reply_lang_code, _ = _detect_language(reply_text)
                if turn_lang_code in {"gu-IN", "mr-IN", "hi-IN"}:
                    tts_lang = turn_lang_code
                elif reply_lang_code in {"gu-IN", "mr-IN", "hi-IN"}:
                    tts_lang = reply_lang_code
                else:
                    tts_lang = "en-IN"

                for evt in pending_events:
                    await websocket.send_json(evt)

                ttfr_ms = (time.perf_counter() - t_turn_start) * 1000.0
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

                _sync_session_cache()
                # Decoupled WebSocket streaming: emit assistant text IMMEDIATELY before generating Sarvam bulbul:v3 TTS
                await websocket.send_json({
                    "event": "transcript",
                    "role": "assistant",
                    "text": reply_text,
                    "language": turn_lang_label,
                    "has_pending_tts": not skip_tts_turn,
                    "latency": {
                        "stt_ms": round(stt_ms, 2),
                        "rag_ms": round(rag_ms, 2),
                        "llm_ms": round(llm_ms, 2),
                        "db_ms": round(db_ms, 2),
                        "tts_ms": 0.0,
                        "ttfr_ms": round(ttfr_ms, 2),
                        "total_turn_ms": round(ttfr_ms, 2),
                    },
                })
                await asyncio.gather(
                    asyncio.to_thread(log_chat_transcript, session_id, "assistant", reply_text, turn_lang_label),
                    asyncio.to_thread(
                        upsert_call_session,
                        session_id=session_id,
                        guard_state=guard.state.value,
                        cif_id=guard.cif_id,
                        language=turn_lang_label,
                    ),
                )
                tts_task = asyncio.create_task(
                    _deliver_async_tts_and_metrics(
                        reply_text_val=reply_text,
                        tts_lang_val=tts_lang,
                        lang_label_val=turn_lang_label,
                        turn_num_val=turn_number,
                        t_start=t_turn_start,
                        stt_v=stt_ms,
                        rag_v=rag_ms,
                        llm_v=llm_ms,
                        db_v=db_ms,
                        ttfr_v=ttfr_ms,
                        intent_val=turn_intent,
                        outcome_val=turn_outcome,
                        unresolved_v=unresolved_flag,
                        skip_tts_flag=skip_tts_turn,
                    )
                )
                turn_tts_spawned = True

            except WebSocketDisconnect:
                raise
            except Exception as turn_exc:
                print(f"[TURN ERROR] {turn_exc}\n{traceback.format_exc()}", flush=True)
                guard.last_error = f"{type(turn_exc).__name__}: {str(turn_exc)[:180]}"
                guard._audit("TURN_ERROR", guard.last_error)
                try:
                    await websocket.send_json(_guard_event(guard))
                except Exception:
                    pass
                active_code = guard.preferred_language if guard.language_locked else session_lang_code
                active_label = guard.preferred_language_label if guard.language_locked else session_lang_label
                err_reply = _technical_error_fallback(guard, active_code, active_label)
                err_tts_lang = active_code if active_code in {"hi-IN", "gu-IN", "mr-IN"} else "en-IN"
                try:
                    await websocket.send_json({
                        "event": "transcript",
                        "role": "assistant",
                        "text": err_reply,
                        "language": active_label,
                        "has_pending_tts": True,
                    })
                    tts_task = asyncio.create_task(
                        _deliver_async_tts_and_metrics(
                            reply_text_val=err_reply,
                            tts_lang_val=err_tts_lang,
                            lang_label_val=active_label,
                            turn_num_val=0,
                            t_start=time.perf_counter(),
                            stt_v=0.0,
                            rag_v=0.0,
                            llm_v=0.0,
                            db_v=0.0,
                            ttfr_v=0.0,
                            intent_val="turn_error",
                            outcome_val="error",
                            unresolved_v=1,
                            skip_tts_flag=False,
                        )
                    )
                    turn_tts_spawned = True
                except Exception:
                    pass
            finally:
                _sync_session_cache()
                if not turn_tts_spawned:
                    try:
                        await websocket.send_json({"event": "turn_complete"})
                    except Exception:
                        pass

    except WebSocketDisconnect:
        if tts_task and not tts_task.done():
            tts_task.cancel()
        _sync_session_cache()
        upsert_call_session(session_id=session_id, guard_state=guard.state.value, cif_id=guard.cif_id, ended=False)
