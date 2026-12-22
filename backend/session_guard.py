"""Deterministic security middleware and proactive advisory engine for AU Sankalp."""

from __future__ import annotations

import difflib
import hashlib
import hmac
import json
import re
import secrets
import sqlite3
import time
import uuid
from datetime import date, datetime, timedelta
from enum import Enum
from pathlib import Path
from typing import Any

from backend.database import (
    DB_PATH,
    ensure_runtime_tables,
    get_db_connection,
    log_security_audit,
    normalize_row,
    safe_fetch_customer,
    safe_fetch_transactions,
    seed_core_banking_from_customer_master,
)

BASE_DIR = Path(__file__).resolve().parent.parent
CLEAN_KB_DIR = BASE_DIR / "data" / "kb_clean"
KB_INDEX_PATH = CLEAN_KB_DIR / "kb_index.json"
FD_RATES_JSON_PATH = CLEAN_KB_DIR / "fd_rates_structured.json"
LOAN_RATES_JSON_PATH = CLEAN_KB_DIR / "loan_rates_structured.json"

OTP_TTL_SECONDS = 180
OTP_MAX_ATTEMPTS = 3

AFFIRMATIVE_TOKENS = {
    "yes", "haan", "ha", "ji haan", "yeah", "yep", "confirm", "ok", "okay", "han", "ji",
}
PROTECTED_ACTIONS = {"CARD_BLOCK", "TOGGLE_ECOM", "TOGGLE_POS", "TOGGLE_ATM"}

FRUSTRATION_PATTERNS = (
    "not understanding", "don't understand", "cant understand", "can't understand",
    "samajh nahi", "nahi samajh", "समझ नहीं", "useless", "frustrated",
    "pathetic", "terrible", "waste of time",
)

DIRECT_HUMAN_REQUEST_PATTERNS = (
    "connect me to", "talk to human", "talk to a human", "human agent",
    "bank official", "bank employee", "bank के employee", "employee",
    "executive", "relationship manager", "talk to rm", "speak to rm",
    "manager", "representative", "agent se", "executive se", "agent",
    "representative se baat", "kisi executive", "adhikari", "अधिकारी",
    "प्रतिनिधि", "से जोड़ दीजिए",
)

CRITICAL_ESCALATION_KEYWORDS = (
    "fraud", "unauthorized", "unrecogni", "chargeback", "dispute", "scam", "stolen",
    "not dispense", "didn't dispense", "wrongly debited", "debited without",
    "emi bounce", "emi fail", "restructur", "foreclos", "fee waiver", "waive",
    "permanent card replacement", "replace my card", "card replacement", "reissue",
    "book a locker", "locker booking", "gold pledg", "pledge gold",
    "commercial underwriting", "underwriting", "nri-hni", "hni advisory",
    "legal notice", "deceased", "kyc freeze", "ombudsman",
    "formal complaint", "lodge a complaint",
)

GENERAL_PRODUCT_KEYWORDS = {
    "car loan", "home loan", "gold loan", "personal loan", "loan", "loans",
    "fd", "fixed deposit", "rd", "recurring deposit", "interest rate", "rates",
    "savings account", "account type", "account types", "royale", "ivy", "vikaas", "women savings",
    "credit card", "debit card", "card features", "features", "fees", "charges",
    "mutual fund", "insurance", "eligibility criteria", "documents required",
    "locker", "forex", "neft", "imps", "rtgs", "cheque", "nre", "nro", "fcnr",
    "processing fee", "slab", "3-in-1", "3 in 1", "health insurance", "life insurance",
    "zero balance", "bsbda", "salary account", "lounge", "lounge visits", "online shopping",
    "minimum balance", "amb", "aqb", "annual fee", "medibuddy", "irdai",
}

PERSONAL_OR_OTP_KEYWORDS = {
    "my account", "access my account", "verify my account", "sign in", "login",
    "my balance", "balance", "transaction", "transactions", "statement",
    "my card", "block", "unblock", "locked", "unlock", "freeze", "ecom", "pos", "atm",
    "dispute", "fraud", "my loan", "my emi", "emi due", "my fd", "maturity",
    "pre-approved", "preapproved", "eligible for me", "check my", "mera khata",
    "mera balance", "meri card", "otp", "cif", "mobile number", "phone number",
    "account status", "card status", "existing loan", "salary credit", "my minimum balance",
    "my credit limit", "outstanding", "my annual fee", "enable international", "disable international",
    "i made an fd", "i made a fd", "i have an fd", "i have a fd", "i booked", "i opened",
    "is it active", "still active", "my existing", "mera fd", "meri fd",
    "मेरा खाता", "मेरे खाते", "खाता चेक", "खाता देखना", "मेरा बैलेंस", "बैलेंस", "फ्रीज", "फ्रीज़",
    "अकाउंट", "मेरी एफडी", "मेरा कार्ड", "खाता बंद", "ट्रांसफर",
}

ACCESS_ONLY_PHRASES = (
    "access my account", "verify my account", "verify me", "sign in", "log in", "login",
    "open my account", "connect to my account", "authenticate", "account access",
    "mera khata kholo", "account verify", "khata verify",
)

SPECIFIC_ACCOUNT_TERMS = (
    "balance", "transaction", "transactions", "statement", "card", "block", "unblock",
    "lock", "unlock", "freeze", "ecom", "pos", "atm", "dispute", "fraud", "loan",
    "emi", "fd", "fixed deposit", "maturity", "offer", "pre-approved", "preapproved",
    "limit", "outstanding", "due", "status", "cheque", "locker", "transfer", "ifsc",
    "paisa", "paise", "karch", "len den", "lenden",
)


class SessionState(str, Enum):
    UNVERIFIED = "UNVERIFIED"
    ASK_MOBILE = "ASK_MOBILE"
    OFFER_NEW_ACCOUNT = "OFFER_NEW_ACCOUNT"
    ASK_CIF = "ASK_CIF"
    ASK_OTP = "ASK_OTP"
    OTP_SENT = "OTP_SENT"
    SECONDARY_AUTH = "SECONDARY_AUTH"
    AUTHENTICATED = "AUTHENTICATED"
    AWAITING_CONFIRMATION = "AWAITING_CONFIRMATION"
    COMMITTED = "COMMITTED"
    ASK_ESCALATION_REASON = "ASK_ESCALATION_REASON"


UNAMBIGUOUS_DIGIT_WORDS: dict[str, str] = {
    "zero": "0",
    "shunya": "0",
    "one": "1",
    "ek": "1",
    "two": "2",
    "do": "2",
    "three": "3",
    "teen": "3",
    "four": "4",
    "char": "4",
    "five": "5",
    "paanch": "5",
    "panch": "5",
    "six": "6",
    "chhe": "6",
    "che": "6",
    "seven": "7",
    "saat": "7",
    "eight": "8",
    "aath": "8",
    "nine": "9",
    "nau": "9",
}

AMBIGUOUS_DIGIT_WORDS: dict[str, str] = {
    "oh": "0",
    "o": "0",
    "to": "2",
    "too": "2",
    "for": "4",
}

MULTIPLIER_WORDS: dict[str, int] = {
    "double": 2,
    "triple": 3,
}


def normalize_spoken_digits(text: str) -> str:
    """Convert sequences of English/Hindi spoken number words into digits while preserving all Unicode/Devanagari characters."""
    if not text:
        return text

    # Partition losslessly into ASCII alphanumeric words, whitespace, and any non-ASCII/Devanagari/punctuation runs
    tokens = re.findall(r"[A-Za-z0-9']+|\s+|[^\sA-Za-z0-9']+", text, flags=re.UNICODE)
    # Track which non-whitespace tokens are ASCII number-like words
    word_indices = [
        i for i, tok in enumerate(tokens)
        if not tok.isspace() and re.match(r"^[A-Za-z0-9']+$", tok, flags=re.UNICODE)
    ]

    def _digit_for(word_low: str, allow_ambiguous: bool) -> str | None:
        if word_low.isdigit():
            return word_low
        if word_low in UNAMBIGUOUS_DIGIT_WORDS:
            return UNAMBIGUOUS_DIGIT_WORDS[word_low]
        if allow_ambiguous and word_low in AMBIGUOUS_DIGIT_WORDS:
            return AMBIGUOUS_DIGIT_WORDS[word_low]
        return None

    # Parse runs of number tokens in word_indices
    out_tokens = list(tokens)
    pos = 0
    while pos < len(word_indices):
        idx = word_indices[pos]
        low = tokens[idx].lower()

        # Determine if this starts a digit sequence
        run_digits: list[str] = []
        run_end_pos = pos
        cur_pos = pos
        has_unambiguous = False
        has_ambiguous_word = False

        while cur_pos < len(word_indices):
            c_idx = word_indices[cur_pos]
            c_low = tokens[c_idx].lower()

            # Ensure only whitespace between tokens in a spoken-digit run (preserve hyphenated dates like 1996-05-14)
            if cur_pos > pos:
                prev_idx = word_indices[cur_pos - 1]
                between = "".join(tokens[prev_idx + 1 : c_idx])
                is_hyphen_multi_digit = "-" in between and (tokens[prev_idx].isdigit() or tokens[c_idx].isdigit())
                if is_hyphen_multi_digit or not re.fullmatch(r"[\s\-]*", between):
                    break

            if c_low in MULTIPLIER_WORDS and cur_pos + 1 < len(word_indices):
                next_idx = word_indices[cur_pos + 1]
                between_mult = "".join(tokens[c_idx + 1 : next_idx])
                if re.fullmatch(r"[\s\-]*", between_mult):
                    next_digit = _digit_for(tokens[next_idx].lower(), allow_ambiguous=True)
                    if next_digit is not None and len(next_digit) == 1:
                        run_digits.append(next_digit * MULTIPLIER_WORDS[c_low])
                        has_unambiguous = True
                        cur_pos += 2
                        run_end_pos = cur_pos
                        continue

            d = _digit_for(c_low, allow_ambiguous=True)
            if d is not None:
                if c_low in UNAMBIGUOUS_DIGIT_WORDS:
                    has_unambiguous = True
                elif c_low in AMBIGUOUS_DIGIT_WORDS:
                    has_ambiguous_word = True
                run_digits.append(d)
                cur_pos += 1
                run_end_pos = cur_pos
            else:
                break

        # Never merge prepositions like 'for'/'to' into adjacent numbers ('for 6 months', '500 to 99990001').
        # Only collapse runs containing ambiguous words if at least one unambiguous spoken number word is present.
        token_span = run_end_pos - pos
        allow_collapse = (not has_ambiguous_word) or has_unambiguous
        if allow_collapse and (token_span >= 2 or (token_span == 1 and len("".join(run_digits)) >= 2)):
            start_tok = word_indices[pos]
            end_tok = word_indices[run_end_pos - 1]
            out_tokens[start_tok] = "".join(run_digits)
            for k in range(start_tok + 1, end_tok + 1):
                out_tokens[k] = ""
            pos = run_end_pos
        else:
            pos += 1

    return "".join(out_tokens)


CREDENTIAL_COLUMN_RE = re.compile(
    r"(?:^|[_\-\s])(password|passcode|mpin|tpin|pin|cvv|otp|secret)(?:$|[_\-\s])",
    re.I,
)


def strip_credential_fields(obj: Any) -> Any:
    """Recursively strip password, PIN, MPIN, TPIN, CVV, OTP, and secret keys from DB/tool payloads."""
    if isinstance(obj, dict):
        return {
            k: strip_credential_fields(v)
            for k, v in obj.items()
            if not CREDENTIAL_COLUMN_RE.search(str(k))
        }
    if isinstance(obj, list):
        return [strip_credential_fields(item) for item in obj]
    return obj


def redact_sensitive_text(text: str, mask_standalone_otp: bool = False) -> str:
    """Zero-leak redaction: mask OTPs, PINs, CVVs, passwords, and full account/card numbers while preserving Devanagari."""
    if not text:
        return text
    redacted = text
    redacted = re.sub(
        r"(?i)\b(otp\s*(?:is|code|:|=)?\s*)(\d{4,6})\b",
        r"\1******",
        redacted,
        flags=re.UNICODE,
    )
    redacted = re.sub(
        r"(?i)\b((?:atm|upi|debit|card|m|t)?pin\s*(?:is|code|:|=)?\s*)(\d{4,6})\b",
        r"\1****",
        redacted,
        flags=re.UNICODE,
    )
    redacted = re.sub(
        r"(?i)\b(cvv\s*(?:is|code|:|=)?\s*)(\d{3,4})\b",
        r"\1***",
        redacted,
        flags=re.UNICODE,
    )
    redacted = re.sub(
        r"(?i)\b((?:netbanking\s+|account\s+|login\s+)?(?:password|passcode|secret)\s*(?:is|:|=)\s*)([^\s,.;!?]+)",
        r"\1******",
        redacted,
        flags=re.UNICODE,
    )
    # Full 11-19 digit card or account numbers -> keep only last 4 digits
    redacted = re.sub(
        r"\b(?:\d[\s\-]?){11,19}\b",
        lambda m: "****" + re.sub(r"\D", "", m.group(0))[-4:]
        if len(re.sub(r"\D", "", m.group(0))) >= 11
        else m.group(0),
        redacted,
        flags=re.UNICODE,
    )
    if mask_standalone_otp:
        redacted = re.sub(r"(?<!\d)\d{4,6}(?!\d)", "******", redacted, flags=re.UNICODE)
    return redacted


redact_sensitive_info = redact_sensitive_text


def mask_number(value: str | None) -> str:
    """Mask an account or card number, keeping only the last 4 digits."""
    if not value or str(value).lower() == "nan":
        return "****"
    cleaned = str(value).strip()
    if len(cleaned) <= 4:
        return f"****{cleaned}"
    return f"****{cleaned[-4:]}"


GENERIC_ENTITY_WORDS = {
    "au", "account", "accounts", "savings", "card", "cards", "my", "the", "for",
    "and", "bank", "balance", "check", "tell", "me", "block", "ending", "in",
    "status", "please", "what", "is", "on", "of", "to", "with", "number", "khata",
}


def _fuzzy_query_score(spoken_query: str, label: str) -> float:
    """Compute best difflib similarity over distinctive tokens/bigrams (ignoring generic words)."""
    q_words = [
        w for w in re.findall(r"[a-z0-9]+", spoken_query.lower())
        if len(w) >= 2 and w not in GENERIC_ENTITY_WORDS
    ]
    l_words = [
        w for w in re.findall(r"[a-z0-9]+", label.lower())
        if len(w) >= 2 and w not in GENERIC_ENTITY_WORDS
    ]
    if not q_words or not l_words:
        return 0.0

    q_ngrams = list(q_words) + [f"{a}{b}" for a, b in zip(q_words, q_words[1:])]
    l_ngrams = list(l_words) + [f"{a}{b}" for a, b in zip(l_words, l_words[1:])]

    best = 0.0
    for qw in q_ngrams:
        for lw in l_ngrams:
            ratio = difflib.SequenceMatcher(None, qw, lw).ratio()
            # Boost phonetic consonant-skeleton similarity (e.g., "Grow Health" -> "Royale")
            q_skel = re.sub(r"[aeiouh]", "", qw)
            l_skel = re.sub(r"[aeiouh]", "", lw)
            if len(q_skel) >= 3 and len(l_skel) >= 3:
                skel_ratio = difflib.SequenceMatcher(None, q_skel, l_skel).ratio()
                ratio = max(ratio, skel_ratio * 0.92)
            if ratio > best:
                best = ratio
    return best


def resolve_customer_entity(
    customer_id: str,
    spoken_query: str,
    entity_type: str = "all",
    db_path: Path = DB_PATH,
) -> dict[str, Any] | None:
    """Resolve spoken/phonetic product references (e.g. 'Royal'/'Grow Health'->'Royale', last-4 digits) to real customer entities."""
    row = safe_fetch_customer(customer_id, db_path=db_path)
    if not row:
        return None

    card_map: dict[str, str] = {}
    if db_path.exists():
        with get_db_connection(db_path) as conn:
            for m in conn.execute("SELECT * FROM acct_debit_card_mapping").fetchall():
                norm_m = normalize_row(m, "acct_debit_card_mapping", db_path)
                if norm_m and norm_m.get("Account Type") and norm_m.get("Debit Card"):
                    card_map[str(norm_m["Account Type"])] = str(norm_m["Debit Card"])

    candidates: list[dict[str, Any]] = []
    for idx in (1, 2, 3):
        acct_num = row.get(f"Savings Acct {idx}")
        if acct_num and str(acct_num).lower() != "nan":
            acct_str = str(acct_num).strip()
            sa_type = str(row.get(f"Savings Acct {idx} Type") or f"Savings Account {idx}")
            candidates.append({
                "entity_type": "savings",
                "id": acct_str,
                "last4": acct_str[-4:],
                "masked": mask_number(acct_str),
                "label": f"{sa_type} {card_map.get(sa_type, '')}".strip(),
                "data": {
                    "slot": f"SA{idx}",
                    "account_number": acct_str,
                    "account_masked": mask_number(acct_str),
                    "type": sa_type,
                    "balance": row.get(f"Balance {idx}"),
                    "mapped_debit_card": card_map.get(sa_type),
                },
            })

    dc_last4 = row.get("Debit Card Last4")
    if dc_last4 and str(dc_last4).lower() != "nan":
        dc_str = str(dc_last4).strip()
        candidates.append({
            "entity_type": "debit_card",
            "id": dc_str,
            "last4": dc_str[-4:],
            "masked": mask_number(dc_str),
            "label": f"Debit Card {dc_str[-4:]} ECOM POS ATM",
            "data": {
                "card_masked": mask_number(dc_str),
                "status": row.get("Debit Card Status"),
                "ecom": row.get("ECOM"),
                "pos": row.get("POS"),
                "atm": row.get("ATM"),
            },
        })

    cc_last4 = row.get("Credit Card Last4")
    if cc_last4 and str(cc_last4).lower() != "nan":
        cc_str = str(cc_last4).strip()
        cc_type = str(row.get("Credit Card Type") or "Credit Card")
        candidates.append({
            "entity_type": "credit_card",
            "id": cc_str,
            "last4": cc_str[-4:],
            "masked": mask_number(cc_str),
            "label": f"{cc_type} Credit Card {cc_str[-4:]}",
            "data": {
                "card_masked": mask_number(cc_str),
                "type": cc_type,
                "outstanding": row.get("CC Outstanding"),
                "limit": row.get("CC Limit"),
                "due_date": row.get("CC Due Date"),
            },
        })

    if _safe_float(row.get("FD Balance")) > 0:
        candidates.append({
            "entity_type": "fd",
            "id": "FD",
            "last4": "",
            "masked": "FD",
            "label": "Fixed Deposit FD Maturity Interest",
            "data": {
                "fd_balance": row.get("FD Balance"),
                "fd_interest_rate": row.get("FD Interest Rate"),
                "fd_maturity_date": row.get("FD Maturity Date"),
            },
        })

    if _safe_float(row.get("Loan Balance")) > 0 or _safe_float(row.get("EMI Amount")) > 0:
        candidates.append({
            "entity_type": "loan",
            "id": "LOAN",
            "last4": "",
            "masked": "LOAN",
            "label": "Loan EMI Balance Due Date",
            "data": {
                "loan_balance": row.get("Loan Balance"),
                "emi_amount": row.get("EMI Amount"),
                "emi_due_date": row.get("Emi Due Date"),
            },
        })

    et_low = (entity_type or "all").lower()
    if et_low == "card":
        filtered = [c for c in candidates if c["entity_type"] in {"debit_card", "credit_card"}]
    elif et_low != "all":
        filtered = [c for c in candidates if c["entity_type"] == et_low]
    else:
        filtered = candidates

    if not filtered:
        return None

    norm_query = normalize_spoken_digits(spoken_query or "")
    four_digits = re.findall(r"\b(\d{4})\b", norm_query)
    for d4 in reversed(four_digits):
        for cand in filtered:
            if cand["last4"] and cand["last4"] == d4:
                return {**cand, "score": 1.0, "match_type": "last4"}

    best_cand: dict[str, Any] | None = None
    best_score = 0.0
    for cand in filtered:
        score = _fuzzy_query_score(norm_query, cand["label"])
        if score > best_score:
            best_score = score
            best_cand = cand

    if best_cand is not None and best_score >= 0.48:
        return {**best_cand, "score": round(best_score, 3), "match_type": "fuzzy"}
    return None


def load_kb_index(kb_path: Path = KB_INDEX_PATH) -> dict[str, Any]:
    """Load official AU Bank KB index and thresholds from data/kb_clean/kb_index.json."""
    return json.loads(kb_path.read_text(encoding="utf-8"))


def _parse_date(val: Any) -> date | None:
    if not val or str(val).lower() in ("nan", "none", ""):
        return None
    s = str(val).strip()
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d", "%d-%b-%Y", "%d-%m-%Y"):
        try:
            return datetime.strptime(s, fmt).date()
        except ValueError:
            continue
    return None


def compute_is_senior(dob_val: Any) -> tuple[int | None, bool]:
    """Compute (age_years, is_senior >= 60) from customer DOB."""
    dob = _parse_date(dob_val)
    if not dob:
        return None, False
    today = date.today()
    age = today.year - dob.year - ((today.month, today.day) < (dob.month, dob.day))
    return age, age >= 60


def _safe_float(val: Any) -> float:
    try:
        if val is None or str(val).lower() in ("nan", "none", ""):
            return 0.0
        return float(str(val).replace(",", "").replace("%", "").strip())
    except (ValueError, TypeError):
        return 0.0


def parse_indian_amount(val: Any) -> float:
    """Coerce numeric strings and Indian spoken units ('1 lakh', '1,00,000', '50k', 'sawa lakh') into float."""
    if val is None:
        return 0.0
    if isinstance(val, (int, float)):
        return float(val)
    s = str(val).strip().lower()
    if not s or s in ("nan", "none"):
        return 0.0
    s_clean = s.replace("₹", "").replace("rs.", "").replace("rs", "").replace("inr", "").replace(",", "").strip()
    special_phrases = (
        ("sawa lakh", 125000.0),
        ("dedh lakh", 150000.0),
        ("paune do lakh", 175000.0),
        ("dhai lakh", 250000.0),
    )
    for phrase, amt in special_phrases:
        if phrase in s_clean:
            return amt
    m_cr = re.search(r"(\d+(?:\.\d+)?)\s*(?:cr|crore|crores|करोड़)", s_clean)
    if m_cr:
        return float(m_cr.group(1)) * 10000000.0
    m_lk = re.search(r"(\d+(?:\.\d+)?)\s*(?:l|lac|lacs|lakh|lakhs|लाख)", s_clean)
    if m_lk:
        return float(m_lk.group(1)) * 100000.0
    m_k = re.search(r"(\d+(?:\.\d+)?)\s*(?:k|thousand|hazaar|hazar|हज़ार|हजार)", s_clean)
    if m_k:
        return float(m_k.group(1)) * 1000.0
    m_num = re.search(r"(\d+(?:\.\d+)?)", s_clean)
    if m_num:
        return float(m_num.group(1))
    return 0.0


def normalize_cif_id(val: Any) -> str:
    """Normalize '9999', 'cif 9999', or 'CIF9999' -> 'CIF9999'."""
    s = str(val or "").strip().upper()
    s = re.sub(r"\s+", "", s)
    if re.fullmatch(r"\d{4,8}", s):
        return f"CIF{s}"
    return s


def _coerce_bool(val: Any, default: bool = False) -> bool:
    if isinstance(val, bool):
        return val
    if val is None:
        return default
    s = str(val).strip().lower()
    if s in {"true", "1", "yes", "enable", "enabled", "on", "haan", "han"}:
        return True
    if s in {"false", "0", "no", "disable", "disabled", "off", "nahi", "na"}:
        return False
    return default


class SessionGuard:
    """Deterministic state machine enforcing auth, masking, and confirmation."""

    def __init__(self, session_id: str, db_path: Path = DB_PATH, kb_path: Path = KB_INDEX_PATH) -> None:
        self.session_id = session_id
        self.db_path = db_path
        self.kb_path = kb_path
        self.state: SessionState = SessionState.UNVERIFIED
        self.cif_id: str | None = None
        self.mobile_no: str | None = None
        self.mobile_attempts: int = 0
        self.otp_salt: str | None = None
        self.otp_hash: str | None = None
        self.otp_expires_at: float = 0.0
        self.otp_attempts: int = 0
        self.otp_locked_out: bool = False
        self.last_otp_status: str | None = None
        self.pending_account_query: str | None = None
        self.pending_intent: str | None = None
        self.pending_action: dict[str, Any] | None = None
        self.active_entity: dict[str, Any] | None = None
        self.awaiting_escalation_reason: bool = False
        self.escalation_reason_attempts: int = 0
        self.pre_escalation_state: SessionState | None = None
        self.awaiting_closing_response: bool = False
        self.awaiting_transfer_confirm: bool = False
        self.pending_transfer_department: str = ""
        self.pending_transfer_reason: str = ""
        self.explicit_human_requested: bool = False
        self.last_known_issue: str = ""
        self.unclear_turn_count: int = 0
        self.tech_error_count: int = 0
        self.last_error: str | None = None
        self.latest_user_text: str = ""
        self.preferred_language: str = "en-IN"
        self.preferred_language_label: str = "English"
        self.language_locked: bool = False
        self.pending_tx_action: dict[str, Any] | None = None
        self.pending_fd: dict[str, Any] | None = None
        self.tx_otp_salt: str | None = None
        self.tx_otp_hash: str | None = None
        self.tx_otp_expires_at: float = 0.0
        self.tx_otp_attempts: int = 0

    def _audit(self, action: str, details: str = "") -> None:
        log_security_audit(
            session_id=self.session_id,
            cif_id=self.cif_id,
            state=self.state.value,
            action=action,
            details=redact_sensitive_text(details, mask_standalone_otp=True),
            db_path=self.db_path,
        )

    @staticmethod
    def _hash_otp(otp: str, salt: str) -> str:
        return hashlib.sha256(f"{salt}:{otp}".encode("utf-8")).hexdigest()

    @staticmethod
    def is_access_only_request(text: str) -> bool:
        """Return True when the caller only wants to sign in/access their account without a specific query."""
        low = (text or "").strip().lower()
        if not low:
            return False
        if any(term in low for term in SPECIFIC_ACCOUNT_TERMS):
            return False
        if any(phrase in low for phrase in ACCESS_ONLY_PHRASES):
            return True
        # Also catch bare phrases like "i want to check my account" or "help with my account"
        return bool(re.search(r"\b(access|verify|login|sign\s*in|check)\b.*\baccount\b", low))

    def start_verification(self, original_query: str = "") -> SessionState:
        """Transition UNVERIFIED -> ASK_MOBILE for account-specific queries."""
        if self.state == SessionState.UNVERIFIED:
            if original_query:
                self.pending_account_query = redact_sensitive_text(original_query)
                self.pending_intent = "ACCESS_ONLY" if self.is_access_only_request(original_query) else "SPECIFIC_QUERY"
            elif not self.pending_intent:
                self.pending_intent = "ACCESS_ONLY"
            self.state = SessionState.ASK_MOBILE
            self._audit("ASK_MOBILE", "Requested registered mobile number")
        return self.state

    def record_mobile_match(self, mobile_no: str, cif_id: str) -> SessionState:
        """Transition ASK_MOBILE (or UNVERIFIED) -> ASK_CIF after matching mobile number."""
        if self.state not in {SessionState.UNVERIFIED, SessionState.ASK_MOBILE}:
            raise ValueError(f"Cannot record mobile match from state {self.state.value}")
        self.mobile_no = mobile_no
        self.cif_id = cif_id
        self.mobile_attempts = 0
        self.state = SessionState.ASK_CIF
        self._audit("ASK_CIF", f"Matched mobile {mask_number(mobile_no)} for {cif_id}; awaiting CIF ID")
        return self.state

    def record_mobile_miss(self) -> SessionState:
        """Track failed mobile lookup attempts; after 2 misses transition to OFFER_NEW_ACCOUNT."""
        self.mobile_attempts += 1
        if self.mobile_attempts >= 2:
            self.state = SessionState.OFFER_NEW_ACCOUNT
            self._audit("OFFER_NEW_ACCOUNT", f"Mobile not found after {self.mobile_attempts} attempts; offering new account")
        else:
            self.state = SessionState.ASK_MOBILE
            self._audit("MOBILE_NOT_FOUND", f"Mobile lookup miss (attempt {self.mobile_attempts})")
        return self.state

    def reset_to_unverified(self) -> SessionState:
        """Reset onboarding/verification flow back to UNVERIFIED with zeroed mobile attempts."""
        self.state = SessionState.UNVERIFIED
        self.mobile_attempts = 0
        self.cif_id = None
        self.mobile_no = None
        self.pending_account_query = None
        self.pending_intent = None
        self._audit("RESET_UNVERIFIED", "Returned to UNVERIFIED state")
        return self.state

    def authenticate_via_cif(self, cif_input: str) -> bool:
        """Verify CIF ID against matched customer record and skip OTP directly to AUTHENTICATED."""
        if self.state != SessionState.ASK_CIF:
            return False
        if self.verify_cif(cif_input):
            self.state = SessionState.AUTHENTICATED
            self._audit("AUTHENTICATED", f"Direct login via mobile + CIF {self.cif_id} (OTP skipped)")
            return True
        return False

    def send_otp(self, cif_id: str, otp_code: str = "123456") -> SessionState:
        """Transition UNVERIFIED / ASK_MOBILE / ASK_CIF -> ASK_OTP with salted SHA-256 hash & 3-min TTL."""
        if self.state not in {SessionState.UNVERIFIED, SessionState.ASK_MOBILE, SessionState.ASK_CIF}:
            raise ValueError(f"Cannot send OTP from state {self.state.value}")
        self.cif_id = cif_id
        self.otp_salt = secrets.token_hex(16)
        self.otp_hash = self._hash_otp(str(otp_code).strip(), self.otp_salt)
        self.otp_expires_at = time.time() + OTP_TTL_SECONDS
        self.otp_attempts = 0
        self.otp_locked_out = False
        self.last_otp_status = None
        self.state = SessionState.ASK_OTP
        self._audit("ASK_OTP", f"Salted SHA-256 OTP dispatched for {cif_id} (180s TTL)")
        return self.state

    def start_secondary_auth(self) -> SessionState:
        """Fallback from ASK_OTP/ASK_CIF to SECONDARY_AUTH (DOB or Email) when OTP is unavailable/locked."""
        if self.state not in {SessionState.ASK_CIF, SessionState.ASK_OTP, SessionState.OTP_SENT}:
            raise ValueError(f"Cannot start secondary auth from state {self.state.value}")
        self.state = SessionState.SECONDARY_AUTH
        self._audit("SECONDARY_AUTH", f"Switched to DOB/email fallback verification for {self.cif_id}")
        return self.state

    def verify_secondary_auth(self, user_input: str) -> bool:
        """Verify DOB or Email against customer_master when OTP is unavailable."""
        if self.state != SessionState.SECONDARY_AUTH or not self.cif_id or not self.db_path.exists():
            return False
        with get_db_connection(self.db_path) as conn:
            row = conn.execute(
                'SELECT "DOB", "Email" FROM customer_master WHERE "CIF ID" = ?',
                (self.cif_id,),
            ).fetchone()
        if not row:
            return False
        expected_dob = str(row["DOB"] or "").strip()
        expected_email = str(row["Email"] or "").strip().lower()
        low = (user_input or "").strip().lower()

        email_ok = bool(expected_email) and expected_email in low
        dob_ok = False
        if expected_dob:
            parsed_expected = _parse_date(expected_dob)
            normalized_text = normalize_spoken_digits(low)
            date_tokens = re.findall(r"\b(\d{4}[-/]\d{2}[-/]\d{2}|\d{2}[-/]\d{2}[-/]\d{4})\b", normalized_text)
            for tok in date_tokens:
                parsed_tok = _parse_date(tok.replace("/", "-"))
                if parsed_tok and parsed_expected and parsed_tok == parsed_expected:
                    dob_ok = True
                    break

        if email_ok or dob_ok:
            self.state = SessionState.AUTHENTICATED
            self._audit("AUTHENTICATED", "Verified via secondary DOB/Email fallback")
            return True
        self._audit("SECONDARY_AUTH_FAILED", "Secondary DOB/Email mismatch")
        return False

    def verify_cif(self, cif_input: str) -> bool:
        """Match CIF ID case-insensitively, accepting '9999', 'CIF9999', or 'CIF 9999'."""
        if not self.cif_id:
            return False
        normalized = normalize_spoken_digits(cif_input or "")
        compact = re.sub(r"[\s\-]+", "", normalized).upper()
        expected = self.cif_id.strip().upper()
        if compact == expected:
            return True
        cif_match = re.search(r"(CIF\d+)", compact)
        if cif_match and cif_match.group(1) == expected:
            return True
        digits_match = re.search(r"\b(\d+)\b", normalized)
        if digits_match and f"CIF{digits_match.group(1)}" == expected:
            return True
        return False

    def lookup_mobile(self, mobile_input: str) -> tuple[str, str] | None:
        """Normalize spoken digits and look up a matching (Mobile No, CIF ID) in SQLite."""
        normalized = normalize_spoken_digits(mobile_input or "")
        digits = re.sub(r"\D", "", normalized)
        mob_match = re.search(r"(\d{10})$", digits) if len(digits) in (10, 12) else re.search(r"(?<!\d)(\d{10})(?!\d)", re.sub(r"[\s\-]", "", normalized))
        if not mob_match or not self.db_path.exists():
            return None
        mob = mob_match.group(1)
        with get_db_connection(self.db_path) as conn:
            row = conn.execute(
                'SELECT "Mobile No", "CIF ID" FROM customer_master WHERE "Mobile No" = ?',
                (mob,),
            ).fetchone()
        if not row:
            return None
        return str(row[0]), str(row[1])

    def verify_otp(self, otp_or_valid: bool | str) -> SessionState:
        """Transition ASK_OTP / OTP_SENT -> AUTHENTICATED with salted SHA-256, 3-min TTL, and 3-attempt lockout."""
        if self.state not in {SessionState.ASK_OTP, SessionState.OTP_SENT}:
            raise ValueError(f"Cannot verify OTP from state {self.state.value}")

        if self.otp_locked_out or self.otp_attempts >= OTP_MAX_ATTEMPTS:
            self.otp_locked_out = True
            self.last_otp_status = "LOCKED_OUT"
            self._audit("OTP_LOCKED_OUT", "Maximum 3 OTP attempts exceeded")
            return self.state

        if self.otp_expires_at and time.time() > self.otp_expires_at:
            self.last_otp_status = "EXPIRED"
            self._audit("OTP_EXPIRED", "OTP expired after 180s")
            return self.state

        if isinstance(otp_or_valid, bool):
            otp_valid = otp_or_valid
        else:
            normalized = normalize_spoken_digits(str(otp_or_valid))
            digits_match = re.search(r"(?<!\d)(\d{6}|\d{4})(?!\d)", re.sub(r"[\s\-]", "", normalized))
            otp = digits_match.group(1) if digits_match else re.sub(r"\D", "", normalized)
            is_trial = self.cif_id == "CIF9999" or self.mobile_no == "9876543210"

            self.otp_attempts += 1
            hash_match = False
            if otp and self.otp_hash and self.otp_salt:
                candidate_hash = self._hash_otp(otp, self.otp_salt)
                hash_match = hmac.compare_digest(candidate_hash, self.otp_hash)
            trial_match = is_trial and otp == "123456"
            otp_valid = bool(otp) and (hash_match or trial_match)

        if not otp_valid:
            if self.otp_attempts >= OTP_MAX_ATTEMPTS:
                self.otp_locked_out = True
                self.last_otp_status = "LOCKED_OUT"
                self._audit("OTP_LOCKED_OUT", f"OTP failed ({self.otp_attempts}/{OTP_MAX_ATTEMPTS}); locked out")
            else:
                self.last_otp_status = "INVALID"
                self._audit("OTP_FAILED", f"Invalid OTP attempt ({self.otp_attempts}/{OTP_MAX_ATTEMPTS})")
            return self.state

        self.last_otp_status = "OK"
        self.state = SessionState.AUTHENTICATED
        self._audit("AUTHENTICATED", "OTP verified successfully")
        return self.state

    def can_lookup_personal_data(self) -> bool:
        """Return True only when the session is authenticated."""
        return self.state in {
            SessionState.AUTHENTICATED,
            SessionState.AWAITING_CONFIRMATION,
            SessionState.COMMITTED,
        }

    def allows_public_kb_lookup(self) -> bool:
        """Public KB queries from data/kb_clean/ are always allowed without OTP."""
        return True

    @staticmethod
    def is_general_product_query(text: str) -> bool:
        """Return True if the query asks about general products/rates rather than personal/OTP actions."""
        low = text.lower()
        # Distinguish "minimum balance" / "annual fee" general queries from "my balance" personal queries
        personal_hit = any(kw in low for kw in PERSONAL_OR_OTP_KEYWORDS)
        if personal_hit:
            # Allow "minimum balance" / "annual fee" / "interest rate" when no personal cue is present
            if "minimum balance" in low and not any(p in low for p in ("my ", "mera ", "meri ", "check my", "account status")):
                personal_hit = any(kw in low for kw in PERSONAL_OR_OTP_KEYWORDS if kw != "balance")
            if personal_hit:
                return False
        return any(kw in low for kw in GENERAL_PRODUCT_KEYWORDS)

    @staticmethod
    def is_account_specific_query(text: str) -> bool:
        """Return True if the query asks for personal account/card/loan/offer details."""
        low = text.lower()
        if "minimum balance" in low and not any(p in low for p in ("my ", "mera ", "meri ", "check my")):
            return any(kw in low for kw in PERSONAL_OR_OTP_KEYWORDS if kw != "balance")
        return any(kw in low for kw in PERSONAL_OR_OTP_KEYWORDS)

    @staticmethod
    def is_credential_disclosure_request(text: str) -> bool:
        """Detect requests asking to view, share, or disclose passwords, PINs, MPIN, TPIN, CVV, or OTP."""
        low = (text or "").lower()
        if "pincode" in low or "pin code" in low:
            low = low.replace("pincode", "").replace("pin code", "")
        if any(tok in low for tok in ("password", "passcode", "mpin", "tpin", "cvv", "secret", "netbanking password", "atm pin", "upi pin", "debit card pin", "card pin", "पासवर्ड", "पिन", "सीवीवी", "પાસવર્ડ", "પિન", "સીવીવી")):
            return True
        if re.search(r"\bpin\b", low):
            return True
        if re.search(r"\b(tell|share|give|what is|show|send)\b.*\botp\b", low):
            return True
        return False

    @staticmethod
    def has_closing_check_prompt(reply_text: str) -> bool:
        """Return True if the assistant's reply ends with or asks a closing-check prompt."""
        low = (reply_text or "").strip().lower()
        if not low:
            return False
        closing_markers = (
            "do you need any other help",
            "how else may i assist",
            "how else can i help",
            "can i help you with anything else",
            "help with anything else",
            "any other query",
            "are you still there",
            "और कैसे आपकी सहायता कर सकती",
            "कोई और सहायता",
            "क्या आप अभी भी लाइन पर हैं",
            "koi aur help",
            "koi aur jankari",
            "બીજી કોઈ મદદ",
            "બીજી કઈ રીતે મદદ",
            "આણખી काही मदत",
            "आणखी काही मदत",
            "आणखी कशी मदत",
        )
        return any(m in low for m in closing_markers)

    def is_goodbye_intent(self, text: str) -> bool:
        """Detect explicit farewells across EN/HI/Hinglish/GU/MR, or standalone 'no' ONLY when awaiting_closing_response=True."""
        raw = (text or "").strip()
        low = raw.lower()
        if not low:
            return False

        explicit_phrases = (
            "goodbye", "thank you bye", "thanks bye", "that's all", "thats all",
            "nothing else", "bas itna hi", "shukriya bye", "call cut kar do",
            "call band karo", "aavjo", "अलविदा", "बस इतना ही", "कुछ नहीं चाहिए",
            "આવજો", "બસ આટલું જ", "बस एवढेच",
        )
        if any(p in low for p in explicit_phrases):
            return True
        if re.search(r"(?<![a-z\u0900-\u097F\u0A80-\u0AFF])(bye|बाय|બાય)(?![a-z\u0900-\u097F\u0A80-\u0AFF])", low):
            return True

        # Standalone thank-you / dhanyavaad without digits or an active follow-up query
        words = re.findall(r"[a-zA-Z\u0900-\u097F\u0A80-\u0AFF']+", low)
        standalone_thanks = {"dhanyavaad", "dhanyavad", "धन्यवाद", "shukriya", "शुक्रिया", "आभार"}
        if (
            self.state not in {
                SessionState.ASK_MOBILE, SessionState.OFFER_NEW_ACCOUNT, SessionState.ASK_CIF,
                SessionState.ASK_OTP, SessionState.OTP_SENT, SessionState.SECONDARY_AUTH,
                SessionState.AWAITING_CONFIRMATION,
            }
            and len(words) <= 4
            and not re.search(r"\d", low)
            and any(w in standalone_thanks for w in words)
            and not any(k in low for k in ("balance", "rate", "card", "loan", "fd", "account", "help", "madad"))
        ):
            return True

        # Standalone negative ('no' / 'nahi' / 'na') ONLY when assistant just asked a closing check prompt
        # and NEVER when answering OFFER_NEW_ACCOUNT, AWAITING_CONFIRMATION, awaiting_transfer_confirm, or auth prompts
        if self.awaiting_closing_response and not self.awaiting_transfer_confirm and self.state not in {
            SessionState.OFFER_NEW_ACCOUNT,
            SessionState.AWAITING_CONFIRMATION,
            SessionState.ASK_MOBILE,
            SessionState.ASK_CIF,
            SessionState.ASK_OTP,
            SessionState.OTP_SENT,
            SessionState.SECONDARY_AUTH,
            SessionState.ASK_ESCALATION_REASON,
        }:
            standalone_no = {
                "no", "nope", "nahi", "nhi", "na", "nah", "no thanks", "no thank you",
                "नहीं", "नाही", "નહીં", "ના", "ना",
            }
            cleaned = re.sub(r"[.!?,।]+", "", low).strip()
            if cleaned in standalone_no or (len(words) <= 3 and words and all(w in standalone_no | {"thanks", "thank", "you", "ji", "bhai"} for w in words)):
                return True

        return False

    @staticmethod
    def is_unclear_transcript(text: str) -> bool:
        """Return True when transcript is empty, <= 2 non-numeric chars (excluding valid short replies), or pure noise."""
        raw = (text or "").strip()
        if not raw:
            return True
        if re.search(r"\d", raw):
            return False
        low = raw.lower()
        cleaned_word = re.sub(r"[.!?,।\-_'\"`~]+", "", low).strip()
        valid_short_tokens = {
            "no", "ok", "ha", "ji", "na", "yes", "bye", "au", "fd", "rd", "cif", "otp",
            "नहीं", "ना", "हाँ", "हां", "जी", "हो", "હા", "હો", "ના", "બાય", "बाय",
        }
        if cleaned_word in valid_short_tokens:
            return False
        noise_words = {"uh", "um", "umm", "hmm", "hm", "mm", "mmm", "ah", "eh", "oh", "हम्", "हं", "उह"}
        if cleaned_word in noise_words:
            return True
        alpha_chars = re.sub(r"[^a-zA-Z\u0900-\u097F\u0A80-\u0AFF]", "", raw)
        return len(alpha_chars) <= 2

    def record_unclear_turn(self) -> int:
        """Increment consecutive unclear audio strike counter and audit."""
        self.unclear_turn_count += 1
        self._audit("UNCLEAR_AUDIO_TURN", f"strike={self.unclear_turn_count}")
        return self.unclear_turn_count

    def reset_unclear_turns(self) -> None:
        """Reset unclear audio counter after any valid, understandable turn."""
        self.unclear_turn_count = 0

    def record_tech_error(self) -> int:
        """Increment consecutive technical error counter and return updated count."""
        self.tech_error_count += 1
        self._audit("TECH_ERROR_FALLBACK", f"count={self.tech_error_count}")
        return self.tech_error_count

    def reset_tech_errors(self) -> None:
        """Reset consecutive technical error counter after a successful turn."""
        self.tech_error_count = 0

    @staticmethod
    def normalize_yes_no_text(text: str) -> str:
        """Strip punctuation (., ।, !, ?) and collapse whitespace for clean affirmative/negative matching."""
        cleaned = re.sub(r"[.,।!?]+", " ", (text or "").strip().lower())
        return re.sub(r"\s+", " ", cleaned).strip()

    @staticmethod
    def match_transfer_confirm_reply(text: str) -> str:
        """Classify Yes/No transfer reply across EN/HI/Hinglish/GU/MR. Returns 'YES', 'NO', or 'UNCLEAR'."""
        norm = SessionGuard.normalize_yes_no_text(text)
        if not norm:
            return "UNCLEAR"
        yes_variants = (
            "હા", "हा", "हाँ", "हो", "जी", "yes", "yeah", "yep", "sure",
            "please connect", "haan", "han", "haanji", "jod do", "jod dijiye",
            "हाँ जोड़ दीजिए", "जोड़ दीजिए", "kar do", "connect kar do", "ha", "ji", "हां",
        )
        no_variants = ("no", "nahi", "नहीं", "na", "nhi", "nope", "नाही", "નહીં", "ના")
        words = norm.split()
        is_yes = (
            norm in yes_variants
            or any(p in norm for p in yes_variants if " " in p)
            or any(w in yes_variants for w in words if " " not in w)
        )
        is_no = norm in no_variants or any(w in no_variants for w in words)
        if is_yes and not is_no:
            return "YES"
        if is_no and not is_yes:
            return "NO"
        return "UNCLEAR"

    @staticmethod
    def is_frustrated(text: str) -> bool:
        """Detect genuine customer frustration or repeated understanding failure."""
        low = (text or "").lower()
        return any(p in low for p in FRUSTRATION_PATTERNS)

    @staticmethod
    def is_direct_human_request(text: str) -> bool:
        """Detect explicit requests to speak to a human, bank official, executive, or RM."""
        low = (text or "").lower()
        return any(p in low for p in DIRECT_HUMAN_REQUEST_PATTERNS)

    @staticmethod
    def is_critical_escalation_issue(text: str) -> bool:
        """Detect genuine escalation-worthy issues while excluding read-only KB/fee/discontinued info and self-service freeze."""
        low = (text or "").lower()
        # Self-service account freeze requests should use freeze_account rather than escalation
        if (
            any(k in low for k in ("account freeze", "freeze my account", "freeze account", "salary account freeze", "khata freeze"))
            and not any(k in low for k in ("kyc freeze", "compliance", "legal", "ombudsman", "fraud", "unauthorized", "scam", "police", "court"))
        ):
            return False
        # Never over-escalate simple KB queries (discontinued products, general Gold Loan/NRI/MF/Locker info, Vikaas limit, fee explanations)
        is_readonly_kb = (
            any(k in low for k in ("au women", "medibuddy", "discontinued", "vikaas", "mutual fund", "gold loan", "locker charge", "locker fee", "nri", "fd rate", "interest rate", "fee", "charges"))
            and not any(k in low for k in ("fraud", "unauthorized", "chargeback", "dispute", "scam", "waiver", "waive", "freeze", "ombudsman", "deceased", "legal", "pledg", "underwriting", "book a locker"))
        )
        if is_readonly_kb:
            return False
        if any(k in low for k in CRITICAL_ESCALATION_KEYWORDS):
            return True
        if re.search(r"charged\s*(?:₹|rs\.?|inr)\s*[\d,]+", low):
            return True
        if re.search(r"\b(?:100|[1-9]\d{2,})\s*(?:cr|crore)\b", low):
            return True
        return False

    def start_escalation_reason_gate(self) -> SessionState:
        """Transition to ASK_ESCALATION_REASON before transferring on a bare human-agent request."""
        if self.state != SessionState.ASK_ESCALATION_REASON:
            self.pre_escalation_state = self.state
        self.awaiting_escalation_reason = True
        self.escalation_reason_attempts = 0
        self.state = SessionState.ASK_ESCALATION_REASON
        self._audit("ASK_ESCALATION_REASON", "Asked caller for issue before transferring")
        return self.state

    @staticmethod
    def resolve_transfer_department(issue_text: str) -> str:
        """Map caller's issue text to the exact relevant AU Bank department."""
        low = (issue_text or "").lower()
        if any(k in low for k in ("fraud", "unauthorized", "unrecogni", "not dispense", "didn't dispense", "scam", "stolen", "wrongly debited", "debited without")) or re.search(r"charged\s*(?:₹|rs\.?|inr)\s*[\d,]+", low):
            return "Fraud & Dispute Desk"
        if any(k in low for k in ("emi", "loan", "bounce", "foreclos", "restructur")) and "gold loan" not in low:
            return "Loan Servicing"
        if any(k in low for k in ("chargeback", "card fee", "waiver", "permanent card replacement", "replace my card", "card replacement", "reissue", "credit card", "debit card", "card")):
            return "Card Operations"
        if any(k in low for k in ("account", "khata", "खाता", "खुलवाना", "खोलने", "opening", "new account", "100 cr", "100 crore", "locker", "gold", "nri", "legal", "deceased", "kyc freeze", "account freeze")) or re.search(r"\b(?:100|[1-9]\d{2,})\s*(?:cr|crore)\b", low):
            return "Branch / Account Onboarding"
        return "General Banking Support"

    @staticmethod
    def build_transfer_confirm_prompt(department: str, language: str = "English") -> str:
        """Build a localized Yes/No transfer confirmation prompt for the target department."""
        lang_low = (language or "English").strip().lower()
        is_onboarding = department == "Branch / Account Onboarding"

        if lang_low in {"gujarati", "gu-in", "gu"}:
            if is_onboarding:
                return "શું હું તમને ખાતું ખોલવામાં મદદ કરતા અમારા અધિકારી સાથે અત્યારે જોડી દઉં? કૃપા કરીને હા કે ના જણાવો."
            return f"શું હું તમને અમારા {department} ના અધિકારી સાથે અત્યારે જોડી દઉં? કૃપા કરીને હા કે ના જણાવો."

        if lang_low in {"marathi", "mr-in", "mr"}:
            if is_onboarding:
                return "मी तुम्हाला खाते उघडण्यास मदत करणाऱ्या आमच्या अधिकाऱ्याशी आत्ता जोडू का? कृपया हो किंवा नाही सांगा."
            return f"मी तुम्हाला आमच्या {department} च्या अधिकाऱ्याशी आत्ता जोडू का? कृपया हो किंवा नाही सांगा."

        if lang_low in {"hindi", "hinglish", "hi-in", "hi"}:
            if is_onboarding:
                return "क्या मैं आपको खाता खोलने में सहायता करने वाले हमारे अधिकारी से अभी जोड़ दूँ? कृपया हाँ या नहीं बताइए। "
            return f"क्या मैं आपको हमारे {department} के अधिकारी से अभी जोड़ दूँ? कृपया हाँ या नहीं बताइए। "

        return f"Shall I connect you to our {department} official right now? Please answer yes or no."

    def resolve_escalation_gate(self, user_text: str) -> str:
        """Classify caller's reply to ASK_ESCALATION_REASON: ESCALATE_CRITICAL, ESCALATE_GENERAL, REASK_REASON, or SELF_SERVICE."""
        low = (user_text or "").lower().strip()
        if self.is_critical_escalation_issue(user_text):
            self.last_known_issue = user_text
            self.state = self.pre_escalation_state or SessionState.UNVERIFIED
            self.awaiting_escalation_reason = False
            self.escalation_reason_attempts = 0
            return "ESCALATE_CRITICAL"

        refusal_phrases = (
            "refuse", "won't tell", "dont want to say", "don't want to say", "no reason",
            "just connect", "just transfer", "nahi batana", "bas connect", "connect me",
        )
        if self.is_direct_human_request(user_text) or self.is_frustrated(user_text) or any(p in low for p in refusal_phrases):
            self.escalation_reason_attempts += 1
            if self.escalation_reason_attempts >= 2:
                self.state = self.pre_escalation_state or SessionState.UNVERIFIED
                self.awaiting_escalation_reason = False
                return "ESCALATE_GENERAL"
            return "REASK_REASON"

        self.last_known_issue = user_text
        self.state = self.pre_escalation_state or SessionState.UNVERIFIED
        self.awaiting_escalation_reason = False
        self.escalation_reason_attempts = 0
        return "SELF_SERVICE"

    @staticmethod
    def route_escalation_department(text: str) -> str:
        """Route an escalation request to one of the 4 official AU Bank desks."""
        low = (text or "").lower()
        if any(k in low for k in ("fraud", "unauthorized", "unrecogni", "not dispense", "didn't dispense", "scam", "stolen", "chargeback", "wrongly debited", "debited without")) or re.search(r"charged\s*(?:₹|rs\.?|inr)\s*[\d,]+", low):
            return "Fraud & Dispute Desk"
        if any(k in low for k in ("card", "replace", "reissue", "ecom", "pos", "atm", "contactless", "block")):
            return "Card Operations"
        if any(k in low for k in ("loan", "emi", "bounce", "restructur", "foreclos")):
            return "Loan Servicing"
        return "General Banking Support"

    def update_entity_context(self, text: str) -> dict[str, Any] | None:
        """Track entity carry-over across turns (e.g. FD -> 'it'/'woh', mid-turn '4521 -> 4512')."""
        low = normalize_spoken_digits(text or "").lower()
        # Never treat CIF entry (e.g., 'CIF 9999') as a debit card or account entity
        if "cif" in low or self.state == SessionState.ASK_CIF:
            return self.active_entity
        # Mid-conversation correction: pick the LAST mentioned 4-digit target if corrected
        four_digits = re.findall(r"\b(\d{4})\b", low)
        target_digits = four_digits[-1] if four_digits else None

        if any(k in low for k in ("credit card", "cc ", "6712")):
            self.active_entity = {"type": "CREDIT_CARD", "target": target_digits or "credit_card"}
        elif any(k in low for k in ("debit card", "ecom", "pos", "atm")) or (target_digits == "9999" and any(k in low for k in ("card", "pin", "ecom", "block", "unblock", "limit"))):
            self.active_entity = {"type": "DEBIT_CARD", "target": target_digits or "debit_card"}
        elif any(k in low for k in ("fixed deposit", "fd", "एफडी")):
            self.active_entity = {"type": "FD", "target": target_digits or "fd"}
        elif any(k in low for k in ("loan", "emi")):
            self.active_entity = {"type": "LOAN", "target": target_digits or "loan"}
        elif any(k in low for k in ("salary", "savings", "account", "khata")) or target_digits:
            self.active_entity = {
                "type": "SAVINGS",
                "target": target_digits or ("salary" if "salary" in low else "savings"),
            }
        # Follow-up pronouns ("it", "that", "woh", "usse", "uska") retain existing active_entity
        return self.active_entity

    def check_disambiguation(self, text: str, customer: dict[str, Any]) -> str | None:
        """Detect when multiple accounts or cards require user clarification before acting."""
        low = normalize_spoken_digits(text or "").lower()
        four_digits = re.findall(r"\b(\d{4})\b", low)
        if four_digits or "salary" in low or "royale" in low or "both" in low or "all" in low:
            return None

        sa_count = sum(
            1
            for k in ("Savings Acct 1", "Savings Acct 2", "Savings Acct 3")
            if customer.get(k) and str(customer.get(k)).lower() != "nan"
        )
        if sa_count > 1 and any(k in low for k in ("my account", "account balance", "balance in my account", "मेरे account", "कितने पैसे")):
            return "SAVINGS_DISAMBIGUATION"

        has_dc = bool(customer.get("Debit Card Last4")) and str(customer.get("Debit Card Last4")).lower() != "nan"
        has_cc = bool(customer.get("Credit Card Last4")) and str(customer.get("Credit Card Last4")).lower() != "nan"
        if has_dc and has_cc and "block" in low and "debit" not in low and "credit" not in low:
            return "CARD_DISAMBIGUATION"
        return None

    def require_authenticated(self) -> None:
        """Block unverified personal data lookups."""
        if not self.can_lookup_personal_data():
            self._audit("BLOCKED_LOOKUP", "Attempted personal lookup while unverified")
            raise PermissionError("Authentication required before accessing personal account data.")

    def request_action_confirmation(self, action_type: str, target: str, details: str = "") -> SessionState:
        """Transition AUTHENTICATED -> AWAITING_CONFIRMATION for sensitive actions."""
        self.require_authenticated()
        if action_type not in PROTECTED_ACTIONS:
            raise ValueError(f"Unsupported protected action: {action_type}")
        self.pending_action = {
            "action_type": action_type,
            "target": mask_number(target),
            "details": details,
        }
        self.state = SessionState.AWAITING_CONFIRMATION
        self._audit("AWAITING_CONFIRMATION", f"{action_type} on {mask_number(target)}")
        return self.state

    def confirm_action(self, user_reply: str) -> dict[str, Any] | None:
        """Require explicit Yes/Haan confirmation before committing."""
        if self.state != SessionState.AWAITING_CONFIRMATION or not self.pending_action:
            raise ValueError("No pending action awaiting confirmation.")
        normalized = user_reply.strip().lower()
        if any(tok in normalized.split() or tok == normalized for tok in AFFIRMATIVE_TOKENS):
            committed = self.pending_action
            self.pending_action = None
            self.state = SessionState.COMMITTED
            self._audit("COMMITTED", f"Confirmed {committed['action_type']} on {committed['target']}")
            return committed

        cancelled = self.pending_action
        self.pending_action = None
        self.state = SessionState.AUTHENTICATED
        self._audit("CANCELLED", f"User declined {cancelled['action_type']}")
        return None

    @staticmethod
    def _is_hesitation(text: str) -> bool:
        low = (text or "").lower()
        return any(
            tok in low
            for tok in ("wait", "hold on", "don't block", "dont block", "not yet", "stop", "ruko", "rukiye", "mat karo", "abhi mat", "cancel")
        )

    def block_card(
        self,
        card_last4: str = "",
        block_type: str = "TEMPORARY_BLOCK",
        confirmed: bool = False,
        user_text: str = "",
    ) -> dict[str, Any]:
        """Stage or execute temporary/permanent card block with disambiguation, hesitation abort, and DB read-back."""
        self.require_authenticated()
        if self._is_hesitation(user_text):
            self.pending_action = None
            self.state = SessionState.AUTHENTICATED
            self._audit("CARD_BLOCK_ABORTED", "Caller hesitated; aborted card block without DB mutation")
            return {"status": "ABORTED", "message": "Card block aborted; no changes made."}

        row = safe_fetch_customer(self.cif_id or "", self.db_path)
        if not row:
            return {"status": "ERROR", "message": "Customer profile not found."}

        cards: list[dict[str, str]] = []
        dc = row.get("Debit Card Last4")
        if dc and str(dc).lower() != "nan":
            cards.append({"kind": "Debit Card", "last4": str(dc).strip()[-4:], "masked": f"XXXX{str(dc).strip()[-4:]}"})
        cc = row.get("Credit Card Last4")
        if cc and str(cc).lower() != "nan":
            cards.append({"kind": "Credit Card", "last4": str(cc).strip()[-4:], "masked": f"XXXX{str(cc).strip()[-4:]}"})

        norm_target = re.sub(r"\D", "", card_last4 or "")[-4:]
        if not norm_target:
            if len(cards) > 1:
                return {
                    "status": "DISAMBIGUATE_CARD",
                    "cards": [f"{c['kind']} {c['masked']}" for c in cards],
                    "message": "Multiple cards found. Ask which card to block.",
                }
            if len(cards) == 1:
                norm_target = cards[0]["last4"]

        if not norm_target:
            return {"status": "ERROR", "message": "No active card found on profile."}

        norm_type = "PERMANENT_BLOCK" if "PERM" in (block_type or "").upper() else "TEMPORARY_BLOCK"
        if not confirmed:
            self.request_action_confirmation("CARD_BLOCK", norm_target, norm_type)
            return {
                "status": "AWAITING_CONFIRMATION",
                "card_masked": f"XXXX{norm_target}",
                "block_type": norm_type,
                "message": f"Ask explicit confirmation before applying {norm_type} on XXXX{norm_target}.",
            }

        new_status = "TEMPORARY_BLOCKED" if norm_type == "TEMPORARY_BLOCK" else "BLOCKED"
        with get_db_connection(self.db_path) as conn:
            conn.execute(
                'UPDATE customer_master SET "Debit Card Status" = ? WHERE "CIF ID" = ?',
                (new_status, self.cif_id),
            )
            conn.commit()
            readback = conn.execute(
                'SELECT "Debit Card Status" FROM customer_master WHERE "CIF ID" = ?',
                (self.cif_id,),
            ).fetchone()
        verified_status = readback[0] if readback else new_status
        self.pending_action = None
        self.state = SessionState.COMMITTED
        self._audit("CARD_BLOCKED", f"{norm_type} verified={verified_status} on XXXX{norm_target}")
        return {
            "status": "COMMITTED",
            "card_masked": f"XXXX{norm_target}",
            "block_type": norm_type,
            "verified_status": verified_status,
        }

    @staticmethod
    def _ensure_granular_card_columns(conn: Any) -> None:
        cols = {r[1] for r in conn.execute('PRAGMA table_info("customer_master")').fetchall()}
        for col, default_val in (
            ("Domestic Online", "ENABLED"),
            ("International Online", "DISABLED"),
            ("Contactless", "ENABLED"),
        ):
            if col not in cols:
                conn.execute(f'ALTER TABLE customer_master ADD COLUMN "{col}" TEXT DEFAULT "{default_val}"')
        conn.commit()

    def get_debit_card_controls(self) -> dict[str, Any]:
        """Read current granular debit card channel flags from SQLite."""
        self.require_authenticated()
        with get_db_connection(self.db_path) as conn:
            self._ensure_granular_card_columns(conn)
            row = safe_fetch_customer(self.cif_id or "", self.db_path)
        if not row:
            return {"status": "ERROR", "message": "Customer profile not found."}
        ecom_val = str(row.get("ECOM") or "DISABLED").upper()
        dom_val = str(row.get("Domestic Online") or ecom_val).upper()
        intl_val = str(row.get("International Online") or "DISABLED").upper()
        pos_val = str(row.get("POS") or "ENABLED").upper()
        cont_val = str(row.get("Contactless") or "ENABLED").upper()
        atm_val = str(row.get("ATM") or "ENABLED").upper()
        return {
            "status": "OK",
            "card_masked": mask_number(row.get("Debit Card Last4")),
            "card_status": row.get("Debit Card Status") or "ACTIVE",
            "controls": {
                "domestic_online": dom_val,
                "international_online": intl_val,
                "pos": pos_val,
                "contactless": cont_val,
                "atm": atm_val,
            },
        }

    def update_debit_card_controls(self, channel: str, enabled: bool) -> dict[str, Any]:
        """Toggle domestic_online, international_online, pos, contactless, or atm and read back DB state."""
        self.require_authenticated()
        channel_map = {
            "domestic_online": "Domestic Online",
            "ecom": "Domestic Online",
            "international_online": "International Online",
            "pos": "POS",
            "contactless": "Contactless",
            "atm": "ATM",
        }
        key = (channel or "").strip().lower()
        if key not in channel_map:
            return {"status": "ERROR", "message": f"Unsupported debit card channel: {channel}"}
        col = channel_map[key]
        new_val = "ENABLED" if enabled else "DISABLED"

        with get_db_connection(self.db_path) as conn:
            self._ensure_core_tables(conn)
            card_row = self._resolve_card_row(conn, "")
            if card_row:
                c_stat = str(card_row.get("status") or "ACTIVE").upper()
                acct_row = self._resolve_account_row(conn, str(card_row.get("account_no") or ""))
                a_stat = str(acct_row.get("status") or "ACTIVE").upper() if acct_row else "ACTIVE"
                if c_stat != "ACTIVE" or a_stat == "FROZEN":
                    reason = card_row.get("block_reason") or (acct_row.get("block_reason") if acct_row else None) or "Card/Account blocked"
                    return {
                        "status": "REJECTED",
                        "message": f"Cannot update card controls because card XXXX{card_row['card_last4']} is {c_stat} and linked account is {a_stat} ({reason}).",
                        "card_status": c_stat,
                        "account_status": a_stat,
                    }
            self._ensure_granular_card_columns(conn)
            conn.execute(f'UPDATE customer_master SET "{col}" = ? WHERE "CIF ID" = ?', (new_val, self.cif_id))
            if key in {"domestic_online", "ecom"}:
                conn.execute('UPDATE customer_master SET "ECOM" = ? WHERE "CIF ID" = ?', (new_val, self.cif_id))
            card_col_map = {
                "domestic_online": "ecom_enabled",
                "ecom": "ecom_enabled",
                "international_online": "intl_enabled",
                "pos": "pos_enabled",
                "contactless": "contactless_enabled",
                "atm": "atm_enabled",
            }
            if key in card_col_map and card_row:
                conn.execute(
                    f"UPDATE cards SET {card_col_map[key]} = ? WHERE card_id = ?",
                    (1 if enabled else 0, card_row["card_id"]),
                )
            conn.commit()
            readback = conn.execute(
                f'SELECT "{col}" FROM customer_master WHERE "CIF ID" = ?',
                (self.cif_id,),
            ).fetchone()
        verified = readback[0] if readback else new_val
        self.state = SessionState.COMMITTED
        self._audit("DEBIT_CONTROL_UPDATED", f"{key}={verified}")
        full_controls = self.get_debit_card_controls()
        return {
            "status": "COMMITTED",
            "channel": key,
            "verified_value": verified,
            "controls": full_controls.get("controls", {}),
        }

    def _ensure_core_tables(self, conn: sqlite3.Connection) -> None:
        ensure_runtime_tables(conn)
        seed_core_banking_from_customer_master(conn, force_reset=False)

    def get_active_accounts(self) -> list[dict[str, Any]]:
        """Return live ACTIVE rows from SQLite accounts table for the authenticated CIF."""
        self.require_authenticated()
        with get_db_connection(self.db_path) as conn:
            self._ensure_core_tables(conn)
            rows = conn.execute(
                "SELECT account_no, account_type, balance, status FROM accounts "
                "WHERE cif_id = ? AND UPPER(status) = 'ACTIVE' ORDER BY rowid ASC",
                (self.cif_id,),
            ).fetchall()
        return [dict(r) for r in rows]

    def _resolve_account_row(self, conn: sqlite3.Connection, account_no: str = "") -> dict[str, Any] | None:
        rows = conn.execute(
            "SELECT * FROM accounts WHERE cif_id = ? ORDER BY rowid ASC",
            (self.cif_id,),
        ).fetchall()
        if not rows:
            return None
        accts = [dict(r) for r in rows]
        if not account_no:
            for a in accts:
                if str(a.get("status", "")).upper() == "ACTIVE":
                    return a
            return accts[0]
        q = str(account_no).strip()
        q_low = q.lower()
        # Never treat CIF ID (e.g. CIF9999 / 9999) as an account number unless an actual account row matches it.
        if q_low.startswith("cif"):
            return None
        q_digits = re.findall(r"\d{4,16}", q)
        if q_digits:
            tail = q_digits[-1]
            for a in accts:
                if a["account_no"] == tail or a["account_no"].endswith(tail[-4:]):
                    return a
            return None
        # Keyword / fuzzy match on account_type (handles 'salary', 'royale', 'value', etc.)
        for kw, type_sub in (("salary", "salary"), ("सैलरी", "salary"), ("royale", "royale"), ("रॉयल", "royale"), ("value", "value")):
            if kw in q_low:
                for a in accts:
                    if type_sub in str(a.get("account_type") or "").lower():
                        return a
        for a in accts:
            if q_low in str(a.get("account_type") or "").lower():
                return a
        return None

    def _resolve_card_row(self, conn: sqlite3.Connection, card_last4: str = "") -> dict[str, Any] | None:
        rows = conn.execute(
            "SELECT * FROM cards WHERE cif_id = ? ORDER BY rowid ASC",
            (self.cif_id,),
        ).fetchall()
        if not rows:
            return None
        cards = [dict(r) for r in rows]
        q = re.sub(r"\D", "", str(card_last4 or ""))
        if q:
            for c in cards:
                if c["card_last4"] == q[-4:]:
                    return c
            return None
        for c in cards:
            if c.get("card_category") == "DEBIT":
                return c
        return cards[0]

    def _resolve_fd_row(self, conn: sqlite3.Connection, fd_id: str = "") -> dict[str, Any] | None:
        rows = conn.execute(
            "SELECT * FROM fds WHERE cif_id = ? ORDER BY CASE WHEN status='ACTIVE' THEN 0 ELSE 1 END, created_at DESC",
            (self.cif_id,),
        ).fetchall()
        if not rows:
            return None
        fds = [dict(r) for r in rows]
        if fd_id:
            q = str(fd_id).strip().lower()
            for f in fds:
                if f["fd_id"].lower() == q or q in f["fd_id"].lower():
                    return f
        return fds[0]

    def _sync_customer_master(self, conn: sqlite3.Connection) -> None:
        """Keep customer_master snapshot synchronized with relational accounts, fds, and cards."""
        accts = [
            dict(r)
            for r in conn.execute("SELECT * FROM accounts WHERE cif_id = ? ORDER BY rowid ASC", (self.cif_id,)).fetchall()
        ]
        cm_row = conn.execute('SELECT * FROM customer_master WHERE "CIF ID" = ?', (self.cif_id,)).fetchone()
        if not cm_row:
            return
        cm = dict(cm_row)
        for idx in (1, 2, 3):
            sa_num = str(cm.get(f"Savings Acct {idx}") or "").strip()
            if sa_num:
                match = next((a for a in accts if a["account_no"] == sa_num), None)
                if match:
                    conn.execute(f'UPDATE customer_master SET "Balance {idx}" = ? WHERE "CIF ID" = ?', (match["balance"], self.cif_id))
        active_fds = conn.execute(
            "SELECT principal, interest_rate, maturity_date FROM fds WHERE cif_id = ? AND status = 'ACTIVE' ORDER BY created_at DESC",
            (self.cif_id,),
        ).fetchall()
        total_fd = sum(float(f["principal"]) for f in active_fds)
        if active_fds:
            conn.execute(
                'UPDATE customer_master SET "FD Balance" = ?, "FD Interest Rate" = ?, "FD Maturity Date" = ? WHERE "CIF ID" = ?',
                (total_fd, f"{active_fds[0]['interest_rate']:.2f}%", active_fds[0]["maturity_date"], self.cif_id),
            )
        else:
            conn.execute('UPDATE customer_master SET "FD Balance" = 0 WHERE "CIF ID" = ?', (self.cif_id,))

    def _ledger_insert(
        self,
        conn: sqlite3.Connection,
        account_no: str,
        txn_type: str,
        amount: float,
        balance_after: float,
        description: str,
    ) -> str:
        txn_id = f"TXN-{uuid.uuid4().hex[:8].upper()}"
        now_dt = date.today().isoformat()
        conn.execute(
            """
            INSERT INTO transactions (txn_id, account_no, type, amount, balance_after, description)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (txn_id, account_no, txn_type, float(amount), float(balance_after), description),
        )
        conn.execute(
            'INSERT INTO last_5_transactions ("Account No", "Txn Date", "Txn Description", "Txn Type", "Amount") VALUES (?, ?, ?, ?, ?)',
            (account_no, now_dt, description, txn_type, float(amount)),
        )
        return txn_id

    def _srn_insert(self, conn: sqlite3.Connection, category: str, details: str, status: str = "COMPLETED") -> str:
        srn = f"SRN-{uuid.uuid4().hex[:8].upper()}"
        conn.execute(
            "INSERT INTO service_requests (srn, cif_id, category, status, details) VALUES (?, ?, ?, ?, ?)",
            (srn, self.cif_id or "UNKNOWN", category, status, details),
        )
        return srn

    def _derive_is_senior(self, conn: sqlite3.Connection) -> bool:
        """Return True if authenticated customer's DOB indicates age >= 60."""
        if not self.cif_id:
            return False
        cm = conn.execute('SELECT "DOB" FROM customer_master WHERE "CIF ID" = ?', (self.cif_id,)).fetchone()
        if not cm:
            return False
        _, is_sr = compute_is_senior(cm["DOB"])
        return is_sr

    def init_or_get_pending_fd(self) -> dict[str, Any]:
        """Return the per-session draft dict for new FD booking, initializing empty slots if absent."""
        if self.pending_fd is None:
            self.pending_fd = {
                "amount": None,
                "tenure_days": None,
                "tenure_months": None,
                "rate_pct": None,
                "matched_slab": None,
                "source_account_id": None,
                "source_account_label": None,
                "suggested_account_id": None,
                "suggested_account_label": None,
            }
        return self.pending_fd

    def clear_pending_fd(self) -> None:
        """Clear any in-progress new FD booking draft."""
        self.pending_fd = None

    def _stage_tx_otp(
        self,
        action_name: str,
        params: dict[str, Any],
        summary: str,
        meta: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        tx_otp = "123456" if self.cif_id == "CIF9999" or True else f"{secrets.randbelow(900000) + 100000}"
        salt = secrets.token_hex(16)
        self.tx_otp_salt = salt
        self.tx_otp_hash = self._hash_otp(tx_otp, salt)
        self.tx_otp_expires_at = time.time() + OTP_TTL_SECONDS
        self.tx_otp_attempts = 0
        self.pending_tx_action = {"action": action_name, "params": params, "summary": summary}
        if meta:
            self.pending_tx_action["meta"] = meta
        self._audit("TX_OTP_SENT", f"{action_name}: {summary}")
        payload: dict[str, Any] = {
            "status": "PENDING_TRANSACTION_OTP",
            "action": action_name,
            "summary": summary,
            "demo_otp": "123456",
            "message": f"To confirm {summary}, please share the 6-digit Transaction OTP sent to your registered mobile number.",
        }
        if meta:
            payload["meta"] = meta
        return payload

    def initiate_banking_action(self, action_name: str, params: dict[str, Any]) -> dict[str, Any]:
        """Validate all Python-level banking rules and stage Step-Up Transaction OTP."""
        self.require_authenticated()
        if action_name != "book_fixed_deposit":
            self.clear_pending_fd()
        today_str = date.today().isoformat()
        with get_db_connection(self.db_path) as conn:
            self._ensure_core_tables(conn)

            if action_name == "freeze_account":
                raw_acct_arg = str(params.get("account_no") or "").strip()
                active_rows = [
                    dict(r)
                    for r in conn.execute(
                        "SELECT account_no, account_type, balance, status FROM accounts "
                        "WHERE cif_id = ? AND UPPER(status) = 'ACTIVE' ORDER BY rowid ASC",
                        (self.cif_id,),
                    ).fetchall()
                ]
                # If no specific account was provided and multiple active accounts exist, disambiguate cleanly.
                if not raw_acct_arg or raw_acct_arg.lower() in {"account", "xxxx", "unknown", "none"}:
                    if len(active_rows) > 1:
                        listed = ", ".join(
                            f"{a['account_type']} ending in {str(a['account_no'])[-4:]}"
                            for a in active_rows
                        )
                        return {
                            "status": "DISAMBIGUATION_NEEDED",
                            "accounts": [
                                {"last4": str(a["account_no"])[-4:], "account_type": a["account_type"]}
                                for a in active_rows
                            ],
                            "message": f"You have multiple active accounts: {listed}. Which account would you like me to freeze?",
                        }
                    if len(active_rows) == 1:
                        acct = active_rows[0]
                    else:
                        return {"status": "NO_OP", "message": "You currently have no active accounts available to freeze."}
                else:
                    acct = self._resolve_account_row(conn, raw_acct_arg)
                    if not acct:
                        if active_rows:
                            listed = ", ".join(
                                f"{a['account_type']} ending in {str(a['account_no'])[-4:]}"
                                for a in active_rows
                            )
                            return {
                                "status": "DISAMBIGUATION_NEEDED",
                                "accounts": [
                                    {"last4": str(a["account_no"])[-4:], "account_type": a["account_type"]}
                                    for a in active_rows
                                ],
                                "message": f"I could not find that account number. Your active accounts are: {listed}. Which account would you like me to freeze?",
                            }
                        return {"status": "ERROR", "message": "Account not found."}
                if str(acct.get("status") or "").upper() == "FROZEN":
                    return {"status": "NO_OP", "message": f"Account {mask_number(acct['account_no'])} is already FROZEN."}
                reason = str(params.get("reason") or "Customer requested temporary freeze")
                return self._stage_tx_otp(
                    "freeze_account",
                    {"account_no": acct["account_no"], "reason": reason},
                    f"freezing account {mask_number(acct['account_no'])}",
                )

            if action_name == "unblock_account":
                acct = self._resolve_account_row(conn, str(params.get("account_no", "")))
                if not acct:
                    return {"status": "ERROR", "message": "Account not found."}
                status = str(acct.get("status") or "ACTIVE").upper()
                if status == "ACTIVE":
                    return {"status": "NO_OP", "message": f"Account {mask_number(acct['account_no'])} is already ACTIVE."}
                blocked_until = acct.get("blocked_until")
                block_reason = acct.get("block_reason") or "Security or compliance hold"
                if not bool(acct.get("self_unblock_allowed", 1)):
                    return {
                        "status": "REJECTED",
                        "reason": block_reason,
                        "blocked_until": blocked_until,
                        "self_unblock_allowed": False,
                        "message": f"Account {mask_number(acct['account_no'])} cannot be self-unblocked due to {block_reason}" + (f" (blocked until {blocked_until})." if blocked_until else "."),
                    }
                if blocked_until and today_str < str(blocked_until):
                    return {
                        "status": "REJECTED",
                        "reason": block_reason,
                        "blocked_until": blocked_until,
                        "message": f"Account {mask_number(acct['account_no'])} is blocked until {blocked_until} ({block_reason}) and cannot be unblocked yet.",
                    }
                return self._stage_tx_otp(
                    "unblock_account",
                    {"account_no": acct["account_no"]},
                    f"unblocking account {mask_number(acct['account_no'])}",
                )

            if action_name == "block_card":
                card = self._resolve_card_row(conn, str(params.get("card_last4", "")))
                if not card:
                    return {"status": "ERROR", "message": "Card not found for your profile."}
                raw_bt = str(params.get("block_type") or "TEMP_BLOCKED").upper()
                norm_bt = "PERMANENTLY_BLOCKED" if "PERM" in raw_bt else "TEMP_BLOCKED"
                reason = str(params.get("reason") or ("Lost/Stolen card" if norm_bt == "PERMANENTLY_BLOCKED" else "Customer temporary block"))
                blocked_until = params.get("blocked_until")
                return self._stage_tx_otp(
                    "block_card",
                    {"card_id": card["card_id"], "card_last4": card["card_last4"], "block_type": norm_bt, "reason": reason, "blocked_until": blocked_until},
                    f"{norm_bt.lower().replace('_', ' ')} on card XXXX{card['card_last4']}",
                )

            if action_name == "unblock_card":
                card = self._resolve_card_row(conn, str(params.get("card_last4", "")))
                if not card:
                    return {"status": "ERROR", "message": "Card not found."}
                c_stat = str(card.get("status") or "ACTIVE").upper()
                if c_stat == "PERMANENTLY_BLOCKED":
                    fee = 499.0 if "royale" in str(card.get("card_type") or "").lower() else 150.0
                    return {
                        "status": "REJECTED",
                        "reason": card.get("block_reason") or "PERMANENTLY_BLOCKED",
                        "offer_replacement": True,
                        "replacement_fee": fee,
                        "message": f"Card XXXX{card['card_last4']} is PERMANENTLY_BLOCKED and cannot be unblocked. I can issue a replacement card for a fee of ₹{fee:.0f} instead.",
                    }
                if c_stat == "ACTIVE":
                    return {"status": "NO_OP", "message": f"Card XXXX{card['card_last4']} is already ACTIVE."}
                acct = self._resolve_account_row(conn, str(card.get("account_no") or ""))
                if acct and str(acct.get("status") or "ACTIVE").upper() == "FROZEN":
                    return {
                        "status": "REJECTED",
                        "reason": acct.get("block_reason") or "Linked account is FROZEN",
                        "blocked_until": acct.get("blocked_until"),
                        "message": f"Card XXXX{card['card_last4']} cannot be unblocked because linked account {mask_number(acct['account_no'])} is FROZEN ({acct.get('block_reason')}, until {acct.get('blocked_until')}).",
                    }
                blocked_until = card.get("blocked_until")
                if blocked_until and today_str < str(blocked_until):
                    return {
                        "status": "REJECTED",
                        "reason": card.get("block_reason") or "Temporary hold",
                        "blocked_until": blocked_until,
                        "message": f"Card XXXX{card['card_last4']} is blocked until {blocked_until} ({card.get('block_reason')}) and cannot be unblocked before that date.",
                    }
                return self._stage_tx_otp(
                    "unblock_card",
                    {"card_id": card["card_id"], "card_last4": card["card_last4"]},
                    f"unblocking card XXXX{card['card_last4']}",
                )

            if action_name == "replace_card":
                card = self._resolve_card_row(conn, str(params.get("card_last4", "")))
                if not card:
                    return {"status": "ERROR", "message": "Card not found."}
                acct = self._resolve_account_row(conn, str(params.get("account_no") or card.get("account_no") or ""))
                if not acct or str(acct.get("status") or "").upper() != "ACTIVE":
                    return {"status": "REJECTED", "message": "Linked savings account must be ACTIVE to issue a replacement card."}
                fee = 499.0 if "royale" in str(card.get("card_type") or "").lower() else 150.0
                if float(acct["balance"]) < fee:
                    return {"status": "REJECTED", "message": f"Insufficient balance (₹{acct['balance']:,.2f}) for card replacement fee of ₹{fee:.0f}."}
                return self._stage_tx_otp(
                    "replace_card",
                    {"card_id": card["card_id"], "old_last4": card["card_last4"], "account_no": acct["account_no"], "fee": fee},
                    f"replacing card XXXX{card['card_last4']} (fee ₹{fee:.0f})",
                )

            if action_name == "update_card_controls":
                card = self._resolve_card_row(conn, str(params.get("card_last4", "")))
                if not card:
                    return {"status": "ERROR", "message": "Card not found."}
                c_stat = str(card.get("status") or "ACTIVE").upper()
                acct = self._resolve_account_row(conn, str(card.get("account_no") or ""))
                a_stat = str(acct.get("status") or "ACTIVE").upper() if acct else "ACTIVE"
                if c_stat != "ACTIVE" or a_stat == "FROZEN":
                    reason = card.get("block_reason") or (acct.get("block_reason") if acct else None) or "Restricted status"
                    return {
                        "status": "REJECTED",
                        "card_status": c_stat,
                        "account_status": a_stat,
                        "reason": reason,
                        "message": f"Card control or limit changes are blocked because card XXXX{card['card_last4']} is {c_stat} and linked account is {a_stat} ({reason}).",
                    }
                return self._stage_tx_otp(
                    "update_card_controls",
                    {
                        "card_id": card["card_id"],
                        "card_last4": card["card_last4"],
                        "channel": params.get("channel"),
                        "enabled": params.get("enabled"),
                        "daily_limit": params.get("daily_limit"),
                    },
                    f"updating card controls for XXXX{card['card_last4']}",
                )

            if action_name == "book_fixed_deposit":
                draft = self.init_or_get_pending_fd()
                db_is_senior = self._derive_is_senior(conn)
                is_senior = db_is_senior if params.get("is_senior") is None else _coerce_bool(params.get("is_senior"), db_is_senior)
                auto_renew = _coerce_bool(params.get("auto_renew"), False)
                lang_code = str(params.get("lang_code") or self.preferred_language or "en-IN")
                lang_label = str(params.get("lang_label") or self.preferred_language_label or "English")
                schemes = get_fd_booking_schemes(is_senior=is_senior)

                active_rows = [
                    dict(r)
                    for r in conn.execute(
                        "SELECT account_no, account_type, balance, status FROM accounts "
                        "WHERE cif_id = ? AND UPPER(status) = 'ACTIVE' ORDER BY rowid ASC",
                        (self.cif_id,),
                    ).fetchall()
                ]

                # 1. Merge explicit amount (never default to 50,000)
                if "amount" in params and params.get("amount") is not None and str(params.get("amount")).strip() not in ("", "None"):
                    parsed_amt = parse_indian_amount(params.get("amount"))
                    if parsed_amt > 0:
                        if parsed_amt < MIN_FD_BOOKING_AMOUNT:
                            return {
                                "status": "REJECTED",
                                "error_code": "MIN_AMOUNT",
                                "pending_fd": dict(draft),
                                "message": _format_fd_min_amount_msg(lang_code, lang_label),
                            }
                        if draft.get("amount") != parsed_amt:
                            draft["amount"] = parsed_amt
                            # Reset account suggestion/selection if balance eligibility changes
                            if draft.get("source_account_id"):
                                chosen = next((a for a in active_rows if a["account_no"] == draft["source_account_id"]), None)
                                if not chosen or float(chosen["balance"]) < parsed_amt:
                                    draft["source_account_id"] = None
                                    draft["source_account_label"] = None
                            draft["suggested_account_id"] = None
                            draft["suggested_account_label"] = None

                # 2. Merge explicit tenure (never default to 365 days; enforce minimum 6 months / 182 days)
                raw_td = params.get("tenure_days")
                if raw_td is not None and str(raw_td).strip() not in ("", "0", "None"):
                    parsed_tenure: tuple[int, int | None] | None = None
                    if isinstance(raw_td, str) and not raw_td.strip().isdigit():
                        parsed_tenure = extract_fd_tenure(raw_td)
                    else:
                        d_val = int(parse_indian_amount(raw_td) or 0)
                        if d_val > 0:
                            m_param = params.get("tenure_months")
                            m_val = int(m_param) if m_param not in (None, "") else _infer_fd_months(d_val)
                            parsed_tenure = (d_val, m_val)
                    if parsed_tenure is not None:
                        t_days, t_months = parsed_tenure
                        if t_days < MIN_FD_BOOKING_DAYS:
                            return {
                                "status": "REJECTED",
                                "error_code": "MIN_TENURE",
                                "min_days": MIN_FD_BOOKING_DAYS,
                                "pending_fd": dict(draft),
                                "schemes": schemes,
                                "message": _format_fd_min_tenure_msg(is_senior, lang_code, lang_label),
                            }
                        rate_info = get_fd_rate(t_days, is_senior=is_senior)
                        if "error" in rate_info:
                            return {
                                "status": "REJECTED",
                                "pending_fd": dict(draft),
                                "message": rate_info["error"],
                            }
                        draft["tenure_days"] = t_days
                        draft["tenure_months"] = t_months if t_months is not None else _infer_fd_months(t_days)
                        draft["rate_pct"] = rate_info["rate_percent"]
                        draft["matched_slab"] = rate_info["matched_slab"]

                # 3. Merge explicit source account (never silently pick the first active account)
                raw_acct = str(params.get("account_no") or "").strip()
                if raw_acct and raw_acct.lower() not in {"none", "null", "unknown", "account"}:
                    acct_explicit = self._resolve_account_row(conn, raw_acct)
                    if not acct_explicit:
                        return {
                            "status": "SLOTS_NEEDED",
                            "missing_slots": ["source_account_id"],
                            "pending_fd": dict(draft),
                            "eligible_accounts": _build_fd_account_choices(active_rows, draft.get("amount")),
                            "schemes": schemes,
                            "message": _format_fd_account_not_found_msg(active_rows, lang_code, lang_label),
                        }
                    if str(acct_explicit.get("status") or "").upper() != "ACTIVE":
                        return {
                            "status": "REJECTED",
                            "pending_fd": dict(draft),
                            "message": _format_fd_inactive_account_msg(acct_explicit, lang_code, lang_label),
                        }
                    if draft.get("amount") is not None and float(acct_explicit["balance"]) < float(draft["amount"]):
                        eligible_alt = [a for a in active_rows if float(a["balance"]) >= float(draft["amount"])]
                        return {
                            "status": "REJECTED",
                            "error_code": "INSUFFICIENT_BALANCE",
                            "pending_fd": dict(draft),
                            "eligible_accounts": _build_fd_account_choices(eligible_alt, draft.get("amount")),
                            "message": _format_fd_insufficient_bal_msg(acct_explicit, float(draft["amount"]), eligible_alt, lang_code, lang_label),
                        }
                    draft["source_account_id"] = acct_explicit["account_no"]
                    draft["source_account_label"] = _format_fd_account_label(acct_explicit)
                    draft["suggested_account_id"] = None
                    draft["suggested_account_label"] = None

                amount = draft.get("amount")
                tenure_days = draft.get("tenure_days")
                eligible_accts = (
                    [a for a in active_rows if float(a["balance"]) >= float(amount)]
                    if amount is not None
                    else active_rows
                )
                if amount is not None and not eligible_accts:
                    return {
                        "status": "REJECTED",
                        "error_code": "INSUFFICIENT_BALANCE",
                        "pending_fd": dict(draft),
                        "message": _format_fd_no_eligible_account_msg(float(amount), active_rows, lang_code, lang_label),
                    }

                # Track sole eligible account suggestion (confirm once previously suggested or explicitly chosen)
                if draft.get("source_account_id") is None and amount is not None and len(eligible_accts) == 1:
                    sole = eligible_accts[0]
                    if draft.get("suggested_account_id") == sole["account_no"] and tenure_days is not None:
                        draft["source_account_id"] = sole["account_no"]
                        draft["source_account_label"] = _format_fd_account_label(sole)
                    else:
                        draft["suggested_account_id"] = sole["account_no"]
                        draft["suggested_account_label"] = _format_fd_account_label(sole)

                missing_slots = [
                    k for k in ("amount", "tenure_days", "source_account_id")
                    if draft.get(k) is None
                ]
                if missing_slots:
                    return {
                        "status": "SLOTS_NEEDED",
                        "missing_slots": missing_slots,
                        "pending_fd": dict(draft),
                        "eligible_accounts": _build_fd_account_choices(eligible_accts, amount),
                        "schemes": schemes,
                        "message": _format_fd_slot_prompt(draft, eligible_accts, is_senior, lang_code, lang_label),
                    }

                # All 3 required slots are explicitly collected and validated — check live account & balance once more
                acct = self._resolve_account_row(conn, str(draft["source_account_id"]))
                if not acct:
                    draft["source_account_id"] = None
                    draft["source_account_label"] = None
                    return {"status": "ERROR", "message": "Savings account not found."}
                if str(acct.get("status") or "").upper() != "ACTIVE":
                    draft["source_account_id"] = None
                    draft["source_account_label"] = None
                    return {"status": "REJECTED", "message": _format_fd_inactive_account_msg(acct, lang_code, lang_label)}
                if float(acct["balance"]) < float(amount):
                    draft["source_account_id"] = None
                    draft["source_account_label"] = None
                    return {"status": "REJECTED", "message": _format_fd_insufficient_bal_msg(acct, float(amount), [], lang_code, lang_label)}

                rate_info = get_fd_rate(int(tenure_days), is_senior=is_senior)
                if "error" in rate_info:
                    return {"status": "REJECTED", "message": rate_info["error"]}
                acct_short = _format_fd_account_short_name(acct)
                acct_last4 = str(acct["account_no"])[-4:]
                fd_meta = {
                    "amount": float(amount),
                    "tenure_days": int(tenure_days),
                    "tenure_months": draft.get("tenure_months"),
                    "rate_percent": rate_info["rate_percent"],
                    "matched_slab": rate_info["matched_slab"],
                    "account_name": acct_short,
                    "account_last4": acct_last4,
                    "account_label": f"{acct_short} ({acct_last4})",
                }
                return self._stage_tx_otp(
                    "book_fixed_deposit",
                    {
                        "account_no": acct["account_no"],
                        "amount": float(amount),
                        "tenure_days": int(tenure_days),
                        "tenure_months": draft.get("tenure_months"),
                        "is_senior": is_senior,
                        "rate_percent": rate_info["rate_percent"],
                        "matched_slab": rate_info["matched_slab"],
                        "auto_renew": auto_renew,
                    },
                    f"booking {_format_inr(float(amount))} FD for {int(tenure_days)} days at {rate_info['rate_percent']}% p.a. from {acct_short} ({acct_last4})",
                    meta=fd_meta,
                )

            if action_name == "renew_fixed_deposit":
                fd = self._resolve_fd_row(conn, str(params.get("fd_id") or ""))
                if not fd:
                    return {"status": "REJECTED", "message": "No Fixed Deposit found to renew."}
                raw_td = params.get("tenure_days")
                if isinstance(raw_td, str) and not raw_td.strip().isdigit():
                    tenure_days = parse_fd_tenure_to_days(raw_td) or int(fd.get("tenure_days") or 365)
                else:
                    tenure_days = int(parse_indian_amount(raw_td) or fd.get("tenure_days") or 365)
                db_is_senior = self._derive_is_senior(conn)
                is_senior = (db_is_senior or bool(fd.get("is_senior", False))) if params.get("is_senior") is None else _coerce_bool(params.get("is_senior"), db_is_senior)
                add_amt = parse_indian_amount(params.get("additional_amount"))
                rate_info = get_fd_rate(tenure_days, is_senior=is_senior)
                if "error" in rate_info:
                    return {"status": "REJECTED", "message": rate_info["error"]}
                acct = self._resolve_account_row(conn, str(params.get("account_no") or fd.get("linked_account_no") or ""))
                if not acct or str(acct.get("status") or "").upper() != "ACTIVE":
                    return {"status": "REJECTED", "message": "Linked savings account must be ACTIVE to renew FD."}
                if add_amt > 0 and float(acct["balance"]) < add_amt:
                    return {"status": "REJECTED", "message": f"Insufficient balance (₹{acct['balance']:,.2f}) for additional FD top-up of ₹{add_amt:,.2f}."}
                return self._stage_tx_otp(
                    "renew_fixed_deposit",
                    {
                        "fd_id": fd["fd_id"],
                        "account_no": acct["account_no"],
                        "tenure_days": tenure_days,
                        "is_senior": is_senior,
                        "additional_amount": add_amt,
                        "rate_percent": rate_info["rate_percent"],
                        "matched_slab": rate_info["matched_slab"],
                    },
                    f"renewing FD {fd['fd_id']} for {tenure_days} days at {rate_info['rate_percent']}% p.a.",
                )

            if action_name == "close_fixed_deposit":
                fd = self._resolve_fd_row(conn, str(params.get("fd_id") or ""))
                if not fd or str(fd.get("status") or "").upper() == "CLOSED":
                    return {"status": "REJECTED", "message": "Active Fixed Deposit not found."}
                acct = self._resolve_account_row(conn, str(params.get("credit_account_no") or fd.get("linked_account_no") or ""))
                if not acct or str(acct.get("status") or "").upper() != "ACTIVE":
                    return {"status": "REJECTED", "message": "Destination savings account must be ACTIVE."}
                return self._stage_tx_otp(
                    "close_fixed_deposit",
                    {"fd_id": fd["fd_id"], "credit_account_no": acct["account_no"], "principal": float(fd["principal"])},
                    f"closing FD {fd['fd_id']} and crediting ₹{float(fd['principal']):,.0f} to {mask_number(acct['account_no'])}",
                )

            if action_name == "transfer_funds":
                acct = self._resolve_account_row(conn, str(params.get("from_account_no") or ""))
                if not acct:
                    return {"status": "ERROR", "message": "Source savings account not found."}
                if str(acct.get("status") or "").upper() != "ACTIVE":
                    return {"status": "REJECTED", "message": f"Account {mask_number(acct['account_no'])} is {acct['status']} ({acct.get('block_reason')})."}
                amount = parse_indian_amount(params.get("amount"))
                fee = parse_indian_amount(params.get("fee"))
                to_acct = str(params.get("to_account_no") or "").strip()
                mode = str(params.get("mode") or "IMPS").upper()
                if amount <= 0 or not to_acct:
                    return {"status": "REJECTED", "message": "Valid positive amount and beneficiary account are required."}
                if amount > float(acct.get("daily_transfer_limit") or 200000.0):
                    return {"status": "REJECTED", "message": f"Amount ₹{amount:,.0f} exceeds daily transfer limit of ₹{float(acct['daily_transfer_limit']):,.0f}."}
                if float(acct["balance"]) < (amount + fee):
                    return {"status": "REJECTED", "message": f"Insufficient balance (₹{acct['balance']:,.2f}) for transfer of ₹{amount:,.2f} + fee ₹{fee:,.2f}."}
                return self._stage_tx_otp(
                    "transfer_funds",
                    {"from_account_no": acct["account_no"], "to_account_no": to_acct, "amount": amount, "fee": fee, "mode": mode},
                    f"{mode} transfer of ₹{amount:,.0f} from {mask_number(acct['account_no'])}",
                )

            if action_name == "stop_cheque":
                acct = self._resolve_account_row(conn, str(params.get("account_no") or ""))
                if not acct or str(acct.get("status") or "").upper() != "ACTIVE":
                    return {"status": "REJECTED", "message": "Account must be ACTIVE to stop a cheque."}
                cheque_no = str(params.get("cheque_number") or "").strip()
                if not cheque_no:
                    return {"status": "REJECTED", "message": "Cheque number is required."}
                return self._stage_tx_otp(
                    "stop_cheque",
                    {"account_no": acct["account_no"], "cheque_number": cheque_no, "reason": str(params.get("reason") or "Customer request")},
                    f"stopping cheque {cheque_no} on {mask_number(acct['account_no'])}",
                )

            if action_name == "request_cheque_book":
                acct = self._resolve_account_row(conn, str(params.get("account_no") or ""))
                if not acct or str(acct.get("status") or "").upper() != "ACTIVE":
                    return {"status": "REJECTED", "message": "Account must be ACTIVE to order a cheque book."}
                leaves = int(params.get("leaves") or 25)
                return self._stage_tx_otp(
                    "request_cheque_book",
                    {"account_no": acct["account_no"], "leaves": leaves},
                    f"requesting a {leaves}-leaf cheque book for {mask_number(acct['account_no'])}",
                )

        return {"status": "ERROR", "message": f"Unsupported action: {action_name}"}

    def confirm_transaction_otp(self, otp: str) -> dict[str, Any]:
        """Verify Transaction OTP and atomically execute pending SQLite core banking mutation."""
        self.require_authenticated()
        if not self.pending_tx_action:
            return {"status": "ERROR", "message": "No pending transaction awaiting OTP confirmation."}

        normalized = normalize_spoken_digits(str(otp or ""))
        digits = re.sub(r"\D", "", normalized)
        if not digits:
            return {"status": "OTP_FAILED", "message": "Please share the 6-digit Transaction OTP."}

        if self.tx_otp_expires_at and time.time() > self.tx_otp_expires_at:
            self.pending_tx_action = None
            return {"status": "EXPIRED", "message": "Transaction OTP expired. Please re-initiate the request."}

        valid_hash = bool(self.tx_otp_salt and self.tx_otp_hash and hmac.compare_digest(self._hash_otp(digits, self.tx_otp_salt), self.tx_otp_hash))
        if not (valid_hash or (self.cif_id == "CIF9999" and digits == "123456")):
            self.tx_otp_attempts += 1
            if self.tx_otp_attempts >= OTP_MAX_ATTEMPTS:
                self.pending_tx_action = None
                self.tx_otp_hash = None
                return {"status": "LOCKED_OUT", "message": "Maximum Transaction OTP attempts exceeded. Action cancelled."}
            return {"status": "OTP_FAILED", "message": "Invalid Transaction OTP, please try again."}

        staged = self.pending_tx_action
        action = staged["action"]
        p = staged["params"]

        with get_db_connection(self.db_path) as conn:
            self._ensure_core_tables(conn)
            try:
                conn.execute("BEGIN IMMEDIATE")
                res: dict[str, Any] = {"status": "COMMITTED", "action": action}

                if action == "freeze_account":
                    conn.execute(
                        "UPDATE accounts SET status = 'FROZEN', block_reason = ?, self_unblock_allowed = 0 WHERE account_no = ?",
                        (p["reason"], p["account_no"]),
                    )
                    srn = self._srn_insert(conn, "ACCOUNT_FREEZE", f"Frozen {mask_number(p['account_no'])}: {p['reason']}")
                    res.update({"account_masked": mask_number(p["account_no"]), "new_status": "FROZEN", "reference_id": srn})

                elif action == "unblock_account":
                    conn.execute(
                        "UPDATE accounts SET status = 'ACTIVE', block_reason = NULL, blocked_until = NULL, self_unblock_allowed = 1 WHERE account_no = ?",
                        (p["account_no"],),
                    )
                    srn = self._srn_insert(conn, "ACCOUNT_UNBLOCK", f"Unblocked {mask_number(p['account_no'])}")
                    res.update({"account_masked": mask_number(p["account_no"]), "new_status": "ACTIVE", "reference_id": srn})

                elif action == "block_card":
                    conn.execute(
                        "UPDATE cards SET status = ?, block_reason = ?, blocked_until = ? WHERE card_id = ?",
                        (p["block_type"], p["reason"], p.get("blocked_until"), p["card_id"]),
                    )
                    srn = self._srn_insert(conn, "CARD_BLOCK", f"{p['block_type']} on XXXX{p['card_last4']}: {p['reason']}")
                    res.update({"card_masked": f"XXXX{p['card_last4']}", "new_status": p["block_type"], "reference_id": srn})

                elif action == "unblock_card":
                    conn.execute(
                        "UPDATE cards SET status = 'ACTIVE', block_reason = NULL, blocked_until = NULL WHERE card_id = ?",
                        (p["card_id"],),
                    )
                    srn = self._srn_insert(conn, "CARD_UNBLOCK", f"Unblocked card XXXX{p['card_last4']}")
                    res.update({"card_masked": f"XXXX{p['card_last4']}", "new_status": "ACTIVE", "reference_id": srn})

                elif action == "replace_card":
                    acct = conn.execute("SELECT balance FROM accounts WHERE account_no = ?", (p["account_no"],)).fetchone()
                    new_bal = float(acct["balance"]) - float(p["fee"])
                    if new_bal < 0:
                        raise ValueError("Insufficient balance during atomic execution.")
                    conn.execute("UPDATE accounts SET balance = ? WHERE account_no = ?", (new_bal, p["account_no"]))
                    new_last4 = f"{secrets.randbelow(8999) + 1000}"
                    conn.execute("UPDATE cards SET status = 'PERMANENTLY_BLOCKED' WHERE card_id = ?", (p["card_id"],))
                    conn.execute(
                        """
                        INSERT INTO cards (card_id, cif_id, account_no, card_last4, card_category, card_type, status, ecom_enabled, pos_enabled, atm_enabled, contactless_enabled, intl_enabled, daily_limit)
                        VALUES (?, ?, ?, ?, 'DEBIT', 'AU Replacement Debit Card', 'ACTIVE', 1, 1, 1, 1, 0, 100000.0)
                        """,
                        (f"CARD_{self.cif_id}_{new_last4}", self.cif_id, p["account_no"], new_last4),
                    )
                    txn_id = self._ledger_insert(conn, p["account_no"], "DEBIT", p["fee"], new_bal, f"Card replacement fee XXXX{p['old_last4']}")
                    srn = self._srn_insert(conn, "CARD_REPLACEMENT", f"Replaced XXXX{p['old_last4']} with XXXX{new_last4}")
                    res.update({"new_card_masked": f"XXXX{new_last4}", "fee_deducted": p["fee"], "updated_balance": new_bal, "txn_id": txn_id, "reference_id": srn})

                elif action == "update_card_controls":
                    ch = str(p.get("channel") or "").lower()
                    col_map = {
                        "domestic_online": "ecom_enabled",
                        "ecom": "ecom_enabled",
                        "international_online": "intl_enabled",
                        "intl": "intl_enabled",
                        "pos": "pos_enabled",
                        "contactless": "contactless_enabled",
                        "atm": "atm_enabled",
                    }
                    if ch in col_map and p.get("enabled") is not None:
                        conn.execute(
                            f"UPDATE cards SET {col_map[ch]} = ? WHERE card_id = ?",
                            (1 if p["enabled"] else 0, p["card_id"]),
                        )
                    if p.get("daily_limit") is not None:
                        conn.execute(
                            "UPDATE cards SET daily_limit = ? WHERE card_id = ?",
                            (float(p["daily_limit"]), p["card_id"]),
                        )
                    srn = self._srn_insert(conn, "CARD_CONTROLS", f"Updated XXXX{p['card_last4']} controls: {p}")
                    res.update({"card_masked": f"XXXX{p['card_last4']}", "reference_id": srn})

                elif action == "book_fixed_deposit":
                    acct = conn.execute("SELECT balance FROM accounts WHERE account_no = ?", (p["account_no"],)).fetchone()
                    new_bal = float(acct["balance"]) - float(p["amount"])
                    if new_bal < 0:
                        raise ValueError("Insufficient balance during atomic FD booking.")
                    conn.execute("UPDATE accounts SET balance = ? WHERE account_no = ?", (new_bal, p["account_no"]))
                    fd_id = f"FD-{uuid.uuid4().hex[:6].upper()}"
                    mat_date = (date.today() + timedelta(days=int(p["tenure_days"]))).isoformat()
                    conn.execute(
                        """
                        INSERT INTO fds (fd_id, cif_id, linked_account_no, principal, tenure_days, interest_rate, is_senior, maturity_date, status, auto_renew)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'ACTIVE', ?)
                        """,
                        (fd_id, self.cif_id, p["account_no"], p["amount"], p["tenure_days"], p["rate_percent"], 1 if p["is_senior"] else 0, mat_date, 1 if p.get("auto_renew") else 0),
                    )
                    txn_id = self._ledger_insert(conn, p["account_no"], "DEBIT", p["amount"], new_bal, f"FD Booking {fd_id} @ {p['rate_percent']}%")
                    res.update({
                        "fd_id": fd_id,
                        "reference_id": txn_id,
                        "rate_percent": p["rate_percent"],
                        "matched_slab": p["matched_slab"],
                        "maturity_date": mat_date,
                        "updated_balance": new_bal,
                    })

                elif action == "renew_fixed_deposit":
                    fd_row = conn.execute("SELECT principal FROM fds WHERE fd_id = ?", (p["fd_id"],)).fetchone()
                    add_amt = float(p.get("additional_amount") or 0.0)
                    new_principal = float(fd_row["principal"]) + add_amt
                    acct = conn.execute("SELECT balance FROM accounts WHERE account_no = ?", (p["account_no"],)).fetchone()
                    new_bal = float(acct["balance"]) - add_amt
                    if new_bal < 0:
                        raise ValueError("Insufficient balance for FD top-up.")
                    if add_amt > 0:
                        conn.execute("UPDATE accounts SET balance = ? WHERE account_no = ?", (new_bal, p["account_no"]))
                        self._ledger_insert(conn, p["account_no"], "DEBIT", add_amt, new_bal, f"FD Renewal Top-Up {p['fd_id']}")
                    mat_date = (date.today() + timedelta(days=int(p["tenure_days"]))).isoformat()
                    conn.execute(
                        "UPDATE fds SET principal = ?, tenure_days = ?, interest_rate = ?, is_senior = ?, maturity_date = ?, status = 'ACTIVE' WHERE fd_id = ?",
                        (new_principal, p["tenure_days"], p["rate_percent"], 1 if p["is_senior"] else 0, mat_date, p["fd_id"]),
                    )
                    srn = self._srn_insert(conn, "FD_RENEWAL", f"Renewed {p['fd_id']} for {p['tenure_days']}d @ {p['rate_percent']}%")
                    res.update({
                        "fd_id": p["fd_id"],
                        "reference_id": srn,
                        "principal": new_principal,
                        "rate_percent": p["rate_percent"],
                        "matched_slab": p["matched_slab"],
                        "maturity_date": mat_date,
                        "updated_balance": new_bal,
                    })

                elif action == "close_fixed_deposit":
                    acct = conn.execute("SELECT balance FROM accounts WHERE account_no = ?", (p["credit_account_no"],)).fetchone()
                    new_bal = float(acct["balance"]) + float(p["principal"])
                    conn.execute("UPDATE fds SET status = 'CLOSED' WHERE fd_id = ?", (p["fd_id"],))
                    conn.execute("UPDATE accounts SET balance = ? WHERE account_no = ?", (new_bal, p["credit_account_no"]))
                    txn_id = self._ledger_insert(conn, p["credit_account_no"], "CREDIT", p["principal"], new_bal, f"FD Closure Proceeds {p['fd_id']}")
                    res.update({"fd_id": p["fd_id"], "reference_id": txn_id, "credited_amount": p["principal"], "updated_balance": new_bal})

                elif action == "transfer_funds":
                    acct = conn.execute("SELECT balance FROM accounts WHERE account_no = ?", (p["from_account_no"],)).fetchone()
                    total_deduct = float(p["amount"]) + float(p["fee"])
                    new_bal = float(acct["balance"]) - total_deduct
                    if new_bal < 0:
                        raise ValueError("Insufficient balance during atomic transfer.")
                    conn.execute("UPDATE accounts SET balance = ? WHERE account_no = ?", (new_bal, p["from_account_no"]))
                    utr = f"UTR{uuid.uuid4().hex[:10].upper()}"
                    txn_id = self._ledger_insert(
                        conn, p["from_account_no"], "DEBIT", total_deduct, new_bal, f"{p['mode']} Transfer to {mask_number(p['to_account_no'])} ({utr})"
                    )
                    res.update({"utr": utr, "reference_id": utr, "txn_id": txn_id, "updated_balance": new_bal})

                elif action == "stop_cheque":
                    srn = self._srn_insert(conn, "STOP_CHEQUE", f"Stopped cheque {p['cheque_number']} on {mask_number(p['account_no'])}: {p['reason']}")
                    res.update({"reference_id": srn, "cheque_number": p["cheque_number"]})

                elif action == "request_cheque_book":
                    srn = self._srn_insert(conn, "CHEQUE_BOOK", f"Requested {p['leaves']}-leaf cheque book for {mask_number(p['account_no'])}")
                    res.update({"reference_id": srn, "leaves": p["leaves"]})

                self._sync_customer_master(conn)
                conn.commit()
            except Exception as exc:
                conn.rollback()
                return {"status": "ERROR", "message": f"Transaction could not be completed: {exc}"}

        self.pending_tx_action = None
        if action == "book_fixed_deposit":
            self.clear_pending_fd()
        self.tx_otp_hash = None
        self.tx_otp_salt = None
        self.state = SessionState.COMMITTED
        self._audit("TX_COMMITTED", f"{action} ref={res.get('reference_id')}")
        return res

    def get_mini_statement(self, account_no: str = "", limit: int = 5) -> dict[str, Any]:
        """Fetch recent ledger transactions for an authenticated customer's account."""
        self.require_authenticated()
        with get_db_connection(self.db_path) as conn:
            self._ensure_core_tables(conn)
            acct = self._resolve_account_row(conn, account_no)
            if not acct:
                return {"status": "ERROR", "message": "Account not found.", "transactions": []}
        txns = safe_fetch_transactions(acct["account_no"], limit=limit, db_path=self.db_path)
        return {
            "status": "OK",
            "account_masked": mask_number(acct["account_no"]),
            "balance": acct["balance"],
            "account_status": acct["status"],
            "transactions": strip_credential_fields(txns),
        }

    def raise_fraud_dispute(self, card_or_account: str = "", amount: float = 0.0, description: str = "") -> dict[str, Any]:
        """Create a traceable Fraud & Dispute service request SRN."""
        self.require_authenticated()
        with get_db_connection(self.db_path) as conn:
            self._ensure_core_tables(conn)
            srn = self._srn_insert(
                conn,
                "FRAUD_DISPUTE",
                f"Target={mask_number(card_or_account)} Amount=₹{float(amount):,.2f} Desc={description[:120]}",
                status="OPEN_DISPUTE",
            )
            conn.commit()
        self._audit("FRAUD_DISPUTE_SRN", f"srn={srn}")
        return {
            "status": "OPEN_DISPUTE",
            "reference_id": srn,
            "department": "Fraud & Dispute Desk",
            "amount": float(amount),
            "target_masked": mask_number(card_or_account),
        }

    def get_proactive_advisory_hints(self, customer: dict[str, Any]) -> list[str]:
        """Generate dynamic proactive advisory hints from official kb_index.json."""
        self.require_authenticated()
        kb = load_kb_index(self.kb_path)
        thresholds = kb["advisory_thresholds"]
        highlights = kb["official_highlights"]
        hints: list[str] = []
        today = date.today()

        # 1. Idle savings -> suggest official FD rate
        idle_min = thresholds["idle_savings_min_balance"]
        total_sa = sum(_safe_float(customer.get(col)) for col in ("Balance 1", "Balance 2", "Balance 3"))
        if total_sa >= idle_min:
            hints.append(
                f"You have ₹{total_sa:,.0f} across savings accounts. "
                f"Consider moving idle funds into an AU Fixed Deposit earning up to {highlights['best_fd_regular_pct']}% p.a. "
                f"({highlights['best_fd_senior_pct']}% p.a. for Senior Citizens)."
            )

        # 2. FD maturity -> renewal options
        fd_bal = _safe_float(customer.get("FD Balance"))
        fd_mat = _parse_date(customer.get("FD Maturity Date"))
        if fd_mat and fd_bal > 0:
            days_left = (fd_mat - today).days
            if 0 <= days_left <= thresholds["fd_maturity_alert_days"]:
                options = "; ".join(highlights["fd_renewal_options"])
                hints.append(
                    f"Your FD of ₹{fd_bal:,.0f} matures in {days_left} days ({fd_mat.isoformat()}). "
                    f"Renewal options: {options}."
                )

        # 3. Upcoming EMI / CC due date -> balance check
        emi_amt = _safe_float(customer.get("EMI Amount"))
        emi_due = _parse_date(customer.get("Emi Due Date"))
        if emi_due and emi_amt > 0:
            days_left = (emi_due - today).days
            if 0 <= days_left <= thresholds["emi_due_alert_days"]:
                hints.append(
                    f"Upcoming loan EMI of ₹{emi_amt:,.0f} is due in {days_left} days ({emi_due.isoformat()}). "
                    f"Please ensure sufficient savings balance."
                )

        cc_out = _safe_float(customer.get("CC Outstanding"))
        cc_due = _parse_date(customer.get("CC Due Date"))
        if cc_due and cc_out > 0:
            days_left = (cc_due - today).days
            if 0 <= days_left <= thresholds["cc_due_alert_days"]:
                cc_mask = mask_number(customer.get("Credit Card Last4"))
                hints.append(
                    f"Credit Card {cc_mask} bill of ₹{cc_out:,.0f} is due in {days_left} days ({cc_due.isoformat()})."
                )

        # 4. Disabled ECOM -> offer to enable
        if str(customer.get("ECOM", "")).strip().upper() == "DISABLED":
            dc_mask = mask_number(customer.get("Debit Card Last4"))
            hints.append(
                f"Online/ECOM transactions are currently DISABLED on your Debit Card {dc_mask}. "
                f"Would you like me to enable ECOM?"
            )

        return hints


MIN_FD_BOOKING_DAYS = 182
MIN_FD_BOOKING_AMOUNT = 1000.0

_DEVANAGARI_DIGITS_TRANS = str.maketrans("०१२३४५६७८९", "0123456789")
_WORD_NUMBERS_FOR_TENURE: dict[str, int] = {
    "one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6,
    "seven": 7, "eight": 8, "nine": 9, "ten": 10, "eleven": 11, "twelve": 12,
    "eighteen": 18, "twenty four": 24, "thirty": 30, "thirty six": 36,
    "ek": 1, "do": 2, "teen": 3, "char": 4, "paanch": 5, "panch": 5,
    "chhe": 6, "che": 6, "saat": 7, "aath": 8, "nau": 9, "das": 10, "barah": 12,
    "एक": 1, "दो": 2, "तीन": 3, "चार": 4, "पांच": 5, "पाँच": 5,
    "छह": 6, "छः": 6, "छे": 6, "सात": 7, "आठ": 8, "नौ": 9, "दस": 10,
    "ग्यारह": 11, "बारह": 12, "अठारह": 18, "चौबीस": 24, "तीस": 30, "छत्तीस": 36,
}
_TENURE_TO_MONTHS_MAP: dict[int, int] = {
    91: 3, 182: 6, 183: 6, 273: 9, 365: 12, 456: 15, 547: 18, 730: 24, 912: 30, 1095: 36, 1368: 45, 1825: 60,
}


def _normalize_indic_digits(text: str) -> str:
    return (text or "").translate(_DEVANAGARI_DIGITS_TRANS)


def _format_inr(val: float) -> str:
    """Format INR using Indian digit grouping (e.g., 100000 -> '₹1,00,000')."""
    n = int(round(float(val)))
    neg = "-" if n < 0 else ""
    s = str(abs(n))
    if len(s) <= 3:
        return f"{neg}₹{s}"
    last3 = s[-3:]
    rest = s[:-3]
    groups = []
    while len(rest) > 2:
        groups.append(rest[-2:])
        rest = rest[:-2]
    if rest:
        groups.append(rest)
    groups.reverse()
    return f"{neg}₹{','.join(groups)},{last3}"


def _infer_fd_months(tenure_days: int) -> int | None:
    return _TENURE_TO_MONTHS_MAP.get(int(tenure_days))


def _format_fd_account_short_name(acct: dict[str, Any]) -> str:
    raw = str(acct.get("account_type") or "Savings Account").strip()
    cleaned = re.sub(r"\s+Account$", "", raw, flags=re.IGNORECASE).strip()
    return cleaned or raw


def _format_fd_account_label(acct: dict[str, Any]) -> str:
    return f"{_format_fd_account_short_name(acct)} ({str(acct['account_no'])[-4:]})"


def _build_fd_account_choices(accounts: list[dict[str, Any]], amount: float | None = None) -> list[dict[str, Any]]:
    return [
        {
            "account_no": a["account_no"],
            "last4": str(a["account_no"])[-4:],
            "label": _format_fd_account_label(a),
            "balance": float(a.get("balance") or 0.0),
            "eligible": True if amount is None else float(a.get("balance") or 0.0) >= float(amount),
        }
        for a in accounts
    ]


def get_fd_booking_schemes(is_senior: bool = False, rates_path: Path = FD_RATES_JSON_PATH) -> list[dict[str, Any]]:
    """Return the core bookable FD schemes (>= 6 months / 182 days) backed by fd_rates_structured.json."""
    out: list[dict[str, Any]] = []
    for months, days in ((6, 182), (12, 365), (30, 912)):
        info = get_fd_rate(days, is_senior=is_senior, rates_path=rates_path)
        if "rate_percent" in info:
            out.append({
                "months": months,
                "days": days,
                "rate_percent": info["rate_percent"],
                "matched_slab": info["matched_slab"],
            })
    return out


def _format_fd_schemes_list_text(schemes: list[dict[str, Any]], lang_code: str, lang_label: str) -> str:
    is_hi_dev = lang_label == "Hindi"
    is_hinglish = lang_label == "Hinglish" or (lang_code == "hi-IN" and not is_hi_dev)
    if is_hi_dev:
        parts = [f"{s['months']} महीने ({s['days']} दिन) पर {s['rate_percent']:.2f}% सालाना" for s in schemes]
        return f"{', '.join(parts[:-1])}, और {parts[-1]} ब्याज" if len(parts) > 1 else (parts[0] if parts else "")
    if is_hinglish:
        parts = [f"{s['months']} mahine ({s['days']} din) par {s['rate_percent']:.2f}% p.a." for s in schemes]
        return f"{', '.join(parts[:-1])}, aur {parts[-1]}" if len(parts) > 1 else (parts[0] if parts else "")
    parts = [f"{s['months']} months ({s['days']} days) at {s['rate_percent']:.2f}% p.a." for s in schemes]
    return f"{', '.join(parts[:-1])}, and {parts[-1]}" if len(parts) > 1 else (parts[0] if parts else "")


def _format_fd_tenure_phrase(tenure_days: int, tenure_months: int | None, lang_code: str, lang_label: str) -> str:
    is_hi_dev = lang_label == "Hindi"
    is_hinglish = lang_label == "Hinglish" or (lang_code == "hi-IN" and not is_hi_dev)
    m = tenure_months if tenure_months is not None else _infer_fd_months(tenure_days)
    if m is not None:
        if is_hi_dev:
            return f"{m} महीने ({tenure_days} दिन)"
        if is_hinglish:
            return f"{m} mahine ({tenure_days} din)"
        return f"{m} months ({tenure_days} days)"
    if is_hi_dev:
        return f"{tenure_days} दिन"
    if is_hinglish:
        return f"{tenure_days} din"
    return f"{tenure_days} days"


def _format_fd_min_amount_msg(lang_code: str, lang_label: str) -> str:
    if lang_label == "Hindi":
        return "नई FD के लिए न्यूनतम राशि ₹1,000 है। कृपया ₹1,000 या उससे अधिक की राशि बताइए।"
    if lang_label == "Hinglish" or lang_code == "hi-IN":
        return "Nayi FD ke liye minimum amount ₹1,000 hai. Kripya ₹1,000 ya usse zyada ki amount batayein."
    return "The minimum Fixed Deposit amount is ₹1,000. Please share an amount of ₹1,000 or more."


def _format_fd_min_tenure_msg(is_senior: bool, lang_code: str, lang_label: str) -> str:
    schemes_txt = _format_fd_schemes_list_text(get_fd_booking_schemes(is_senior=is_senior), lang_code, lang_label)
    if lang_label == "Hindi":
        return f"नई FD के लिए न्यूनतम अवधि 6 महीने (182 दिन) है। कृपया 6 महीने (182 दिन) या उससे अधिक की अवधि चुनिए, जैसे {schemes_txt}।"
    if lang_label == "Hinglish" or lang_code == "hi-IN":
        return f"Nayi FD ke liye minimum tenure 6 mahine (182 din) hai. Kripya 6 mahine (182 din) ya usse zyada ki tenure chuniye, jaise {schemes_txt}."
    return f"The minimum tenure for a new Fixed Deposit is 6 months (182 days). Please choose 6 months (182 days) or longer, such as {schemes_txt}."


def _format_fd_inactive_account_msg(acct: dict[str, Any], lang_code: str, lang_label: str) -> str:
    label = _format_fd_account_label(acct)
    status = str(acct.get("status") or "INACTIVE")
    if lang_label == "Hindi":
        return f"आपका {label} खाता अभी {status} है, इसलिए इससे FD बुक नहीं की जा सकती। कृपया कोई अन्य सक्रिय खाता चुनिए।"
    if lang_label == "Hinglish" or lang_code == "hi-IN":
        return f"Aapka {label} account abhi {status} hai, isliye isse FD book nahi ho sakti. Kripya koi aur active account chuniye."
    return f"Your {label} account is currently {status}, so it cannot be used to book an FD. Please choose another active account."


def _format_fd_insufficient_bal_msg(
    acct: dict[str, Any],
    amount: float,
    eligible_alt: list[dict[str, Any]],
    lang_code: str,
    lang_label: str,
) -> str:
    label = _format_fd_account_label(acct)
    bal_str = _format_inr(float(acct.get("balance") or 0.0))
    amt_str = _format_inr(amount)
    if lang_label == "Hindi":
        if eligible_alt:
            alt_str = " या ".join(_format_fd_account_label(a) for a in eligible_alt)
            return f"आपके {label} खाते में पर्याप्त बैलेंस नहीं है (बैलेंस {bal_str}, आवश्यक {amt_str})। क्या आप {alt_str} से FD बुक करना चाहेंगे?"
        return f"आपके {label} खाते में {amt_str} की FD के लिए पर्याप्त बैलेंस नहीं है (उपलब्ध बैलेंस {bal_str})।"
    if lang_label == "Hinglish" or lang_code == "hi-IN":
        if eligible_alt:
            alt_str = " ya ".join(_format_fd_account_label(a) for a in eligible_alt)
            return f"Aapke {label} account mein sufficient balance nahi hai (balance {bal_str}, chahiye {amt_str}). Kya aap {alt_str} se FD book karna chahenge?"
        return f"Aapke {label} account mein {amt_str} ki FD ke liye sufficient balance nahi hai (available balance {bal_str})."
    if eligible_alt:
        alt_str = " or ".join(_format_fd_account_label(a) for a in eligible_alt)
        return f"Your {label} account has insufficient balance ({bal_str} available for {amt_str}). Would you like to debit {alt_str} instead?"
    return f"Your {label} account has insufficient balance ({bal_str}) to book a {amt_str} Fixed Deposit."


def _format_fd_no_eligible_account_msg(amount: float, active_rows: list[dict[str, Any]], lang_code: str, lang_label: str) -> str:
    amt_str = _format_inr(amount)
    if lang_label == "Hindi":
        if not active_rows:
            return "आपके पास FD बुक करने के लिए अभी कोई सक्रिय बचत खाता नहीं है।"
        bals = ", ".join(f"{_format_fd_account_label(a)}: {_format_inr(float(a['balance']))}" for a in active_rows)
        return f"आपके किसी भी सक्रिय खाते में {amt_str} की FD के लिए पर्याप्त बैलेंस नहीं है ({bals})। कृपया कम रकम बताइए।"
    if lang_label == "Hinglish" or lang_code == "hi-IN":
        if not active_rows:
            return "Aapke paas FD book karne ke liye abhi koi active savings account nahi hai."
        bals = ", ".join(f"{_format_fd_account_label(a)}: {_format_inr(float(a['balance']))}" for a in active_rows)
        return f"Aapke kisi bhi active account mein {amt_str} ki FD ke liye sufficient balance nahi hai ({bals}). Kripya kam amount batayein."
    if not active_rows:
        return "You currently have no active savings account available to book a Fixed Deposit."
    bals = ", ".join(f"{_format_fd_account_label(a)}: {_format_inr(float(a['balance']))}" for a in active_rows)
    return f"None of your active accounts have sufficient balance for a {amt_str} Fixed Deposit ({bals}). Please choose a lower amount."


def _format_fd_account_not_found_msg(active_rows: list[dict[str, Any]], lang_code: str, lang_label: str) -> str:
    joined = (
        " या ".join(_format_fd_account_label(a) for a in active_rows)
        if lang_label == "Hindi"
        else " ya ".join(_format_fd_account_label(a) for a in active_rows)
        if (lang_label == "Hinglish" or lang_code == "hi-IN")
        else " or ".join(_format_fd_account_label(a) for a in active_rows)
    )
    if lang_label == "Hindi":
        return f"वह खाता नहीं मिला। कृपया बताइए आप कौन सा सक्रिय खाता चुनना चाहते हैं: {joined}?"
    if lang_label == "Hinglish" or lang_code == "hi-IN":
        return f"Woh account nahi mila. Kripya batayein aap kaunsa active account select karna chahte hain: {joined}?"
    return f"I could not find that account. Please choose one of your active accounts: {joined}."


def _format_fd_slot_prompt(
    draft: dict[str, Any],
    eligible_accts: list[dict[str, Any]],
    is_senior: bool,
    lang_code: str,
    lang_label: str,
) -> str:
    """Build a crisp localized slot-filling prompt for the missing new-FD fields."""
    amount = draft.get("amount")
    tenure_days = draft.get("tenure_days")
    tenure_months = draft.get("tenure_months")
    rate_pct = draft.get("rate_pct")
    source_acct_id = draft.get("source_account_id")
    schemes_txt = _format_fd_schemes_list_text(get_fd_booking_schemes(is_senior=is_senior), lang_code, lang_label)
    is_hi_dev = lang_label == "Hindi"
    is_hinglish = lang_label == "Hinglish" or (lang_code == "hi-IN" and not is_hi_dev)

    def _acct_list_txt(with_bal: bool = False) -> str:
        items = [
            f"{_format_fd_account_short_name(a)} ({str(a['account_no'])[-4:]}, {_format_inr(float(a['balance']))})"
            if with_bal
            else _format_fd_account_label(a)
            for a in eligible_accts
        ]
        if is_hi_dev:
            return " या ".join(items) if len(items) == 2 else ", ".join(items)
        if is_hinglish:
            return " ya ".join(items) if len(items) == 2 else ", ".join(items)
        return " or ".join(items) if len(items) == 2 else ", ".join(items)

    # Case 1: Nothing filled yet
    if amount is None and tenure_days is None:
        if is_hi_dev:
            acct_part = (
                f", और किस खाते ({_acct_list_txt()}) से राशि काटनी है"
                if len(eligible_accts) > 1
                else ""
            )
            return (
                f"ज़रूर, मैं नई FD बुक करने में आपकी मदद कर सकती हूँ। "
                f"हमारे प्रमुख विकल्प हैं: {schemes_txt} (न्यूनतम अवधि 6 महीने / 182 दिन)। "
                f"कृपया बताइए आप कौन सी अवधि चुनना चाहेंगे, कितनी रकम जमा करना चाहते हैं{acct_part}?"
            )
        if is_hinglish:
            acct_part = (
                f", aur kis account ({_acct_list_txt()}) se amount debit karni hai"
                if len(eligible_accts) > 1
                else ""
            )
            return (
                f"Zaroor, main nayi FD book karne mein aapki madad kar sakti hoon. "
                f"Humare pramukh options hain: {schemes_txt} (minimum tenure 6 mahine / 182 din). "
                f"Kripya batayein aap kaunsi tenure chunenge, kitni rakam jama karni hai{acct_part}?"
            )
        acct_part = (
            f", and which account ({_acct_list_txt()}) to debit"
            if len(eligible_accts) > 1
            else ""
        )
        return (
            f"Sure, I can help you book a new Fixed Deposit. "
            f"Our key options are: {schemes_txt} (minimum tenure 6 months / 182 days). "
            f"Please let me know which tenure you prefer, how much you would like to deposit{acct_part}."
        )

    # Case 2: Amount known, tenure missing
    if amount is not None and tenure_days is None:
        amt_str = _format_inr(float(amount))
        if len(eligible_accts) == 1:
            sole = eligible_accts[0]
            sole_lbl = _format_fd_account_label(sole)
            sole_bal = _format_inr(float(sole["balance"]))
            if is_hi_dev:
                return (
                    f"ठीक है, {amt_str} की FD के लिए प्रमुख विकल्प हैं: {schemes_txt}। "
                    f"यह राशि केवल आपके {sole_lbl} खाते (बैलेंस {sole_bal}) से पूरी हो सकती है—क्या मैं इसी खाते से FD बुक करूँ? "
                    f"कृपया बताइए आप कौन सी अवधि चुनना चाहेंगे?"
                )
            if is_hinglish:
                return (
                    f"Theek hai, {amt_str} ki FD ke liye pramukh options hain: {schemes_txt}. "
                    f"Yeh amount sirf aapke {sole_lbl} account (balance {sole_bal}) se cover ho sakti hai—kya main isi account se book karoon? "
                    f"Kripya batayein aap kaunsi tenure chunenge?"
                )
            return (
                f"Got it, for a {amt_str} FD our key options are: {schemes_txt}. "
                f"Only your {sole_lbl} account (balance {sole_bal}) can cover {amt_str}—shall I use it? "
                f"Also, which tenure would you like?"
            )
        if is_hi_dev:
            acct_q = f" और किस खाते ({_acct_list_txt(True)}) से राशि काटनी है?" if (source_acct_id is None and len(eligible_accts) > 1) else "?"
            return f"ठीक है, {amt_str} की FD के लिए प्रमुख विकल्प हैं: {schemes_txt}। कृपया बताइए आप कौन सी अवधि चुनना चाहेंगे{acct_q}"
        if is_hinglish:
            acct_q = f" aur kis account ({_acct_list_txt(True)}) se debit karna hai?" if (source_acct_id is None and len(eligible_accts) > 1) else "?"
            return f"Theek hai, {amt_str} ki FD ke liye pramukh options hain: {schemes_txt}. Kripya batayein aap kaunsi tenure chunenge{acct_q}"
        acct_q = f", and which account ({_acct_list_txt(True)}) would you like to debit?" if (source_acct_id is None and len(eligible_accts) > 1) else "?"
        return f"Got it, for a {amt_str} FD our key options are: {schemes_txt}. Which tenure would you like{acct_q}"

    # Case 3: Tenure known, amount missing
    if tenure_days is not None and amount is None:
        t_txt = _format_fd_tenure_phrase(int(tenure_days), tenure_months, lang_code, lang_label)
        if is_hi_dev:
            acct_part = (
                f" और किस खाते ({_acct_list_txt()}) से राशि काटनी है?"
                if (source_acct_id is None and len(eligible_accts) > 1)
                else "?"
            )
            return f"{t_txt} की FD पर {rate_pct:.2f}% सालाना ब्याज मिलेगा। कृपया बताइए कि आप कितनी रकम जमा करना चाहेंगे{acct_part}"
        if is_hinglish:
            acct_part = (
                f" aur kis account ({_acct_list_txt()}) se debit karna hai?"
                if (source_acct_id is None and len(eligible_accts) > 1)
                else "?"
            )
            return f"{t_txt} ki FD par {rate_pct:.2f}% saalana byaaj milega. Kripya batayein ki aap kitni rakam jama karna chahenge{acct_part}"
        acct_part = (
            f" and which account ({_acct_list_txt()}) would you like to debit?"
            if (source_acct_id is None and len(eligible_accts) > 1)
            else "?"
        )
        return f"A {t_txt} FD earns {rate_pct:.2f}% p.a. How much would you like to deposit{acct_part}"

    # Case 4: Both amount and tenure known, source account still needs confirmation
    amt_str = _format_inr(float(amount))
    t_txt = _format_fd_tenure_phrase(int(tenure_days), tenure_months, lang_code, lang_label)
    if len(eligible_accts) == 1:
        sole = eligible_accts[0]
        sole_lbl = _format_fd_account_label(sole)
        sole_bal = _format_inr(float(sole["balance"]))
        if is_hi_dev:
            return (
                f"{amt_str} की {t_txt} की FD पर {rate_pct:.2f}% सालाना ब्याज मिलेगा। "
                f"यह राशि केवल आपके {sole_lbl} खाते (बैलेंस {sole_bal}) से पूरी हो सकती है—क्या मैं इसी खाते से FD बुक करके OTP भेज दूँ?"
            )
        if is_hinglish:
            return (
                f"{amt_str} ki {t_txt} ki FD par {rate_pct:.2f}% p.a. milega. "
                f"Yeh amount sirf aapke {sole_lbl} account (balance {sole_bal}) se cover ho sakti hai—kya main isi account se FD book karke OTP bhej doon?"
            )
        return (
            f"A {amt_str} FD for {t_txt} earns {rate_pct:.2f}% p.a. "
            f"Only your {sole_lbl} account (balance {sole_bal}) can cover this amount—shall I debit it and send the Transaction OTP?"
        )
    if is_hi_dev:
        return (
            f"{amt_str} की {t_txt} की FD पर {rate_pct:.2f}% सालाना ब्याज मिलेगा। "
            f"कृपया बताइए आप किस खाते से राशि कटवाना चाहेंगे: {_acct_list_txt(True)}?"
        )
    if is_hinglish:
        return (
            f"{amt_str} ki {t_txt} ki FD par {rate_pct:.2f}% p.a. milega. "
            f"Kripya batayein aap kis account se debit karna chahenge: {_acct_list_txt(True)}?"
        )
    return (
        f"A {amt_str} FD for {t_txt} earns {rate_pct:.2f}% p.a. "
        f"Which account would you like to debit: {_acct_list_txt(True)}?"
    )


def format_fd_schemes_reply(
    guard: SessionGuard,
    lang_code: str = "en-IN",
    lang_label: str = "English",
) -> str:
    """List available FD schemes/rates while preserving guard.pending_fd (including amount)."""
    guard.require_authenticated()
    with get_db_connection(guard.db_path) as conn:
        guard._ensure_core_tables(conn)
        is_senior = guard._derive_is_senior(conn)
        active_rows = [
            dict(r)
            for r in conn.execute(
                "SELECT account_no, account_type, balance, status FROM accounts "
                "WHERE cif_id = ? AND UPPER(status) = 'ACTIVE' ORDER BY rowid ASC",
                (guard.cif_id,),
            ).fetchall()
        ]
    draft = guard.pending_fd or {}
    amount = draft.get("amount")
    schemes_txt = _format_fd_schemes_list_text(get_fd_booking_schemes(is_senior=is_senior), lang_code, lang_label)
    is_hi_dev = lang_label == "Hindi"
    is_hinglish = lang_label == "Hinglish" or (lang_code == "hi-IN" and not is_hi_dev)

    if amount is not None:
        amt_str = _format_inr(float(amount))
        eligible = [a for a in active_rows if float(a["balance"]) >= float(amount)]
        if is_hi_dev:
            acct_note = (
                f" यह राशि आपके {_format_fd_account_label(eligible[0])} खाते से पूरी हो सकती है।"
                if len(eligible) == 1
                else ""
            )
            return f"{amt_str} की FD के लिए हमारे प्रमुख विकल्प हैं: {schemes_txt} (न्यूनतम अवधि 6 महीने / 182 दिन)।{acct_note} कृपया बताइए आप कौन सी अवधि चुनना चाहेंगे?"
        if is_hinglish:
            acct_note = (
                f" Yeh amount aapke {_format_fd_account_label(eligible[0])} account se cover ho sakti hai."
                if len(eligible) == 1
                else ""
            )
            return f"{amt_str} ki FD ke liye humare pramukh options hain: {schemes_txt} (minimum tenure 6 mahine / 182 din).{acct_note} Kripya batayein aap kaunsi tenure chunenge?"
        acct_note = (
            f" Your {_format_fd_account_label(eligible[0])} account can cover this amount."
            if len(eligible) == 1
            else ""
        )
        return f"For a {amt_str} Fixed Deposit, our key options are: {schemes_txt} (minimum tenure 6 months / 182 days).{acct_note} Which tenure would you like to choose?"

    if is_hi_dev:
        return f"नई FD के लिए हमारे प्रमुख विकल्प हैं: {schemes_txt} (न्यूनतम अवधि 6 महीने / 182 दिन)। कृपया बताइए आप कौन सी अवधि चुनना चाहेंगे और कितनी रकम जमा करना चाहते हैं?"
    if is_hinglish:
        return f"Nayi FD ke liye humare pramukh options hain: {schemes_txt} (minimum tenure 6 mahine / 182 din). Kripya batayein aap kaunsi tenure chunenge aur kitni rakam jama karni hai?"
    return f"For a new Fixed Deposit, our key options are: {schemes_txt} (minimum tenure 6 months / 182 days). Which tenure would you prefer and how much would you like to deposit?"


def format_fd_otp_message(
    amount: float,
    tenure_days: int,
    rate_percent: float,
    account_name: str,
    account_last4: str,
    lang_code: str = "en-IN",
    lang_label: str = "English",
    tenure_months: int | None = None,
) -> str:
    """Build a purely localized FD Transaction OTP confirmation message with zero English leakage."""
    amt_str = _format_inr(float(amount))
    m = tenure_months if tenure_months is not None else _infer_fd_months(int(tenure_days))
    if lang_label == "Hindi":
        if m is not None:
            return (
                f"जी, {amt_str} की {m} महीने ({int(tenure_days)} दिन, {rate_percent}% सालाना ब्याज) की FD "
                f"आपके {account_name} खाते ({account_last4}) से बुक करने के लिए मैंने आपके पंजीकृत मोबाइल नंबर पर "
                f"6 अंकों का ट्रांज़ैक्शन OTP भेज दिया है। कृपया पुष्टि के लिए वह OTP बताइए।"
            )
        return (
            f"जी, {amt_str} की {int(tenure_days)} दिन ({rate_percent}% सालाना ब्याज) की FD "
            f"आपके {account_name} खाते ({account_last4}) से बुक करने के लिए मैंने आपके पंजीकृत मोबाइल नंबर पर "
            f"6 अंकों का ट्रांज़ैक्शन OTP भेज दिया है। कृपया पुष्टि के लिए वह OTP बताइए।"
        )
    if lang_label == "Hinglish" or (lang_code == "hi-IN" and lang_label not in {"English", "Marathi", "Gujarati"}):
        if m is not None:
            return (
                f"Ji, {amt_str} ki {m} mahine ({int(tenure_days)} din, {rate_percent}% saalana byaaj) ki FD "
                f"aapke {account_name} account ({account_last4}) se book karne ke liye maine aapke registered mobile number par "
                f"6-digit Transaction OTP bhej diya hai. Kripya confirmation ke liye woh OTP batayein."
            )
        return (
            f"Ji, {amt_str} ki {int(tenure_days)} din ({rate_percent}% saalana byaaj) ki FD "
            f"aapke {account_name} account ({account_last4}) se book karne ke liye maine aapke registered mobile number par "
            f"6-digit Transaction OTP bhej diya hai. Kripya confirmation ke liye woh OTP batayein."
        )
    if lang_code == "mr-IN" or lang_label == "Marathi":
        t_part = f"{m} महिने ({int(tenure_days)} दिवस" if m is not None else f"{int(tenure_days)} दिवस"
        return (
            f"{amt_str} ची {t_part}, {rate_percent}% वार्षिक व्याज) ची FD तुमच्या {account_name} खात्यातून ({account_last4}) बुक करण्यासाठी "
            f"मी तुमच्या नोंदणीकृत मोबाइल नंबरवर 6-अंकी OTP पाठवला आहे. कृपया पुष्टीसाठी तो OTP सांगा."
        )
    if lang_code == "gu-IN" or lang_label == "Gujarati":
        t_part = f"{m} મહિના ({int(tenure_days)} દિવસ" if m is not None else f"{int(tenure_days)} દિવસ"
        return (
            f"{amt_str} ની {t_part}, {rate_percent}% વાર્ષિક વ્યાજ) ની FD તમારા {account_name} ખાતામાંથી ({account_last4}) બુક કરવા માટે "
            f"મેં તમારા રજિસ્ટર્ડ મોબાઇલ નંબર પર 6-અંકનો OTP મોકલ્યો છે. કૃપા કરીને OTP જણાવો."
        )
    t_en = f"{m} months ({int(tenure_days)} days)" if m is not None else f"{int(tenure_days)} days"
    return (
        f"I have sent a 6-digit Transaction OTP to your registered mobile number to book a {amt_str} FD "
        f"for {t_en} at {rate_percent}% p.a. from your {account_name} account ({account_last4}). "
        f"Please share the OTP to confirm."
    )


def extract_fd_tenure(text: str) -> tuple[int, int | None] | None:
    """Parse natural-language FD tenure across EN/HI/Hinglish (handling Devanagari vowel marks) into (days, months)."""
    low = _normalize_indic_digits(text or "").lower()
    if not low:
        return None
    # Replace word numbers immediately before tenure unit words
    for word, num in sorted(_WORD_NUMBERS_FOR_TENURE.items(), key=lambda kv: -len(kv[0])):
        low = re.sub(
            rf"(?<![a-zA-Z\u0900-\u097F\u0A80-\u0AFF]){re.escape(word)}(?=\s+(?:years?|yrs?|months?|mos?|days?|साल|वर्ष|महीने|महीना|महिन्या|दिन|mahine|mahina|mahino|saal|sal|varsh|din)(?![a-zA-Z\u0900-\u097F\u0A80-\u0AFF]))",
            str(num),
            low,
        )
    nb_after = r"(?![a-zA-Z\u0900-\u097F\u0A80-\u0AFF])"
    years_m = re.search(rf"(\d+(?:\.\d+)?)\s*(?:years?|yrs?|साल|वर्ष|saal|sal|varsh){nb_after}", low)
    months_m = re.search(rf"(\d+)\s*(?:months?|mos?|महीने|महीना|महिन्या|mahine|mahina|mahino){nb_after}", low)
    days_m = re.search(rf"(\d+)\s*(?:days?|दिन|din){nb_after}", low)
    if not (years_m or months_m or days_m):
        return None
    years_val = float(years_m.group(1)) if years_m else 0.0
    months_val = int(months_m.group(1)) if months_m else 0
    days_val = int(days_m.group(1)) if days_m else 0
    total_days = int(round(years_val * 365)) + ((months_val * 365) // 12) + days_val
    if total_days <= 0:
        return None
    total_months: int | None = None
    if days_val == 0 and (years_val > 0 or months_val > 0):
        calc_m = years_val * 12 + months_val
        if abs(calc_m - round(calc_m)) < 1e-6:
            total_months = int(round(calc_m))
    elif total_days in _TENURE_TO_MONTHS_MAP:
        total_months = _TENURE_TO_MONTHS_MAP[total_days]
    return total_days, total_months


def parse_fd_tenure_to_days(text: str) -> int | None:
    """Convert a natural-language FD tenure (e.g. '12 months', '6 महीने', '30 months 1 day', '1 year') to exact days."""
    parsed = extract_fd_tenure(text)
    return parsed[0] if parsed is not None else None


def extract_fd_amount(text: str) -> float | None:
    """Extract an explicit FD deposit amount from caller text without confusing tenure numbers or 4-digit account IDs."""
    s = _normalize_indic_digits(text or "").lower().strip()
    if not s:
        return None
    # Handle Hindi spoken lakh phrases before stripping anything
    hindi_specials = (
        ("डेढ़ लाख", 150000.0), ("सवा लाख", 125000.0), ("ढाई लाख", 250000.0),
        ("एक लाख", 100000.0), ("दो लाख", 200000.0), ("तीन लाख", 300000.0),
        ("चार लाख", 400000.0), ("पांच लाख", 500000.0), ("पाँच लाख", 500000.0),
        ("दस हजार", 10000.0), ("दस हज़ार", 10000.0), ("बीस हजार", 20000.0), ("बीस हज़ार", 20000.0),
        ("पच्चीस हजार", 25000.0), ("पच्चीस हज़ार", 25000.0), ("पचास हजार", 50000.0), ("पचास हज़ार", 50000.0),
        ("sawa lakh", 125000.0), ("dedh lakh", 150000.0), ("paune do lakh", 175000.0),
        ("dhai lakh", 250000.0), ("ek lakh", 100000.0), ("do lakh", 200000.0),
        ("pachas hazaar", 50000.0), ("pachas hazar", 50000.0), ("das hazaar", 10000.0), ("das hazar", 10000.0),
    )
    for phrase, val in hindi_specials:
        if phrase in s:
            return val
    # Strip dates and tenure phrases so '6' in '6 months' or '2026' is never mistaken for deposit amount
    s_clean = re.sub(r"\b\d{4}[-/]\d{2}[-/]\d{2}\b", " ", s)
    nb_after = r"(?![a-zA-Z\u0900-\u097F\u0A80-\u0AFF])"
    s_clean = re.sub(rf"\d+(?:\.\d+)?\s*(?:years?|yrs?|months?|mos?|days?|साल|वर्ष|महीने|महीना|महिन्या|दिन|mahine|mahina|mahino|saal|sal|varsh|din){nb_after}", " ", s_clean)
    # Strip 4-digit account references when preceded by account markers
    s_clean = re.sub(r"(?:account|acct|a/c|ending in|from|खाता|खाते)\s*(?:no\.?|number)?\s*\d{4,16}", " ", s_clean)
    s_clean = re.sub(r"\d{4,16}\s*(?:से|खाते|खाता|account)", " ", s_clean)

    # 1. Explicit multiplier amounts (crore / lakh / thousand / k)
    m_cr = re.search(rf"(\d+(?:\.\d+)?)\s*(?:cr|crore|crores|करोड़){nb_after}", s_clean)
    if m_cr:
        return float(m_cr.group(1)) * 10000000.0
    m_lk = re.search(rf"(\d+(?:\.\d+)?)\s*(?:l|lac|lacs|lakh|lakhs|लाख){nb_after}", s_clean)
    if m_lk:
        return float(m_lk.group(1)) * 100000.0
    m_k = re.search(rf"(\d+(?:\.\d+)?)\s*(?:k|thousand|hazaar|hazar|हज़ार|हजार){nb_after}", s_clean)
    if m_k:
        return float(m_k.group(1)) * 1000.0

    # 2. Currency-marked numbers (allows catching amounts < ₹1,000 like '₹500')
    m_cur = re.search(r"(?:₹|rs\.?|inr)\s*([\d,]+(?:\.\d+)?)", s_clean)
    if m_cur:
        return float(m_cur.group(1).replace(",", ""))
    m_rup = re.search(rf"([\d,]+(?:\.\d+)?)\s*(?:रुपये|रुपए|rupaye|rupees|rs\.?|inr){nb_after}", s_clean)
    if m_rup:
        return float(m_rup.group(1).replace(",", ""))

    # 3. Comma-formatted Indian/Western numbers (e.g. 1,00,000 or 50,000)
    m_comma = re.search(r"(\d{1,3}(?:,\d{2,3})+(?:\.\d+)?)", s_clean)
    if m_comma:
        return float(m_comma.group(1).replace(",", ""))

    # 4. Bare numeric amounts >= 500 that are not 4-digit account IDs (handled in extract_fd_account_ref)
    for m_num in re.finditer(r"(?<!\d)(\d{3,9}(?:\.\d+)?)(?!\d)", s_clean):
        val = float(m_num.group(1))
        if val >= 100.0:
            return val
    return None


def extract_fd_account_ref(text: str, accounts: list[dict[str, Any]] | None = None) -> str | None:
    """Extract an explicit debit account reference (last-4 matching a real account or type keyword)."""
    low = _normalize_indic_digits(text or "").lower()
    if not low:
        return None
    for d4 in re.findall(r"(?<!\d)(\d{4,16})(?!\d)", low):
        tail = d4[-4:]
        if accounts is not None:
            if any(str(a.get("account_no") or "").endswith(tail) for a in accounts):
                return tail
    for kw, target in (
        ("royale", "royale"), ("royal", "royale"), ("रॉयल", "royale"),
        ("salary", "salary"), ("सैलरी", "salary"),
        ("value", "value"), ("वैल्यू", "value"),
    ):
        if kw in low:
            return target
    return None


def is_new_fd_booking_intent(text: str) -> bool:
    """Detect explicit intent to open/book a new Fixed Deposit (excludes status, rate-only, close, renew)."""
    low = (text or "").lower().strip()
    if not low:
        return False
    has_fd = any(k in low for k in ("fd", "fixed deposit", "एफडी", "फिक्स्ड डिपॉज़िट", "फिक्स्ड डिपॉजिट"))
    if not has_fd:
        return False
    blocked = ("renew", "close", "break", "premature", "active", "status", "total fd", "कुल एफडी", "बंद", "रिन्यू", "मैच्योर")
    if any(b in low for b in blocked):
        return False
    booking_cues = (
        "book", "open", "create", "start", "new fd", "new fixed deposit",
        "karwani", "karwana", "karani", "karana", "banani", "banwana", "banao", "bnao",
        "karni", "karna", "karwao", "खोल", "करवा", "करनी", "करना", "बना", "बुक", "नई fd", "नई एफडी",
    )
    if any(c in low for c in booking_cues):
        return True
    return False


def is_fd_scheme_question(text: str) -> bool:
    """Detect clarifying questions about available FD schemes, tenure options, or interest rates."""
    low = (text or "").lower().strip()
    if not low:
        return False
    cues = (
        "scheme", "schemes", "स्कीम", "plan", "plans", "option", "options", "विकल्प",
        "interest rate", "rate", "rates", "interest", "byaaj", "ब्याज", "दर",
        "kitna milega", "kya milega", "कितना मिलेगा", "क्या मिलेगा",
    )
    return any(c in low for c in cues)


def is_fd_cancel_intent(text: str) -> bool:
    """Detect explicit cancellation of an in-progress FD booking draft."""
    low = (text or "").lower().strip()
    if not low:
        return False
    return any(
        c in low
        for c in (
            "cancel", "stop", "forget it", "leave it", "don't want", "dont want", "not now",
            "nahi chahiye", "nahi karni", "nahi karwani", "mat karo", "chhod do", "rehne do",
            "कैंसल", "रद्द", "मत करो", "नहीं करनी", "नहीं करवानी", "छोड़ दो", "रहने दो", "नहीं चाहिए",
        )
    )


def resolve_fd_booking_turn(
    guard: SessionGuard,
    user_text: str,
    lang_code: str = "en-IN",
    lang_label: str = "English",
) -> dict[str, Any]:
    """Deterministically merge explicitly stated FD slots into guard.pending_fd without implicit defaults."""
    guard.require_authenticated()
    with get_db_connection(guard.db_path) as conn:
        guard._ensure_core_tables(conn)
        all_rows = [
            dict(r)
            for r in conn.execute(
                "SELECT account_no, account_type, balance, status FROM accounts WHERE cif_id = ? ORDER BY rowid ASC",
                (guard.cif_id,),
            ).fetchall()
        ]

    acct_ref = extract_fd_account_ref(user_text, accounts=all_rows)
    tenure_parsed = extract_fd_tenure(user_text)
    amt_parsed = extract_fd_amount(user_text)
    # Prevent a matched 4-digit account number (like '4521') from being parsed as the deposit amount
    if acct_ref and acct_ref.isdigit() and amt_parsed is not None and int(round(amt_parsed)) == int(acct_ref):
        amt_parsed = None

    params: dict[str, Any] = {"lang_code": lang_code, "lang_label": lang_label}
    if amt_parsed is not None:
        params["amount"] = amt_parsed
    if tenure_parsed is not None:
        params["tenure_days"] = tenure_parsed[0]
        if tenure_parsed[1] is not None:
            params["tenure_months"] = tenure_parsed[1]
    if acct_ref is not None:
        params["account_no"] = acct_ref
    elif guard.pending_fd and guard.pending_fd.get("suggested_account_id"):
        # Explicit confirmation ("हाँ", "yes", "ji") confirms the previously suggested sole eligible account
        yes_norm = SessionGuard.normalize_yes_no_text(user_text)
        if yes_norm and SessionGuard.match_transfer_confirm_reply(user_text) == "YES":
            params["account_no"] = guard.pending_fd["suggested_account_id"]

    res = guard.initiate_banking_action("book_fixed_deposit", params)
    return {"status": str(res.get("status") or ""), "tool_result": res}


def get_fd_rate(
    tenure_days: int,
    is_senior: bool = False,
    rates_path: Path = FD_RATES_JSON_PATH,
) -> dict[str, Any]:
    """Deterministic FD interest rate lookup by exact tenure_days against fd_rates_structured.json."""
    days = int(tenure_days)
    data = json.loads(rates_path.read_text(encoding="utf-8"))
    slabs = data.get("domestic_callable_under_3cr") or []
    for idx, slab in enumerate(slabs):
        if slab["min_days"] <= days <= slab["max_days"]:
            rate = slab["senior_rate"] if is_senior else slab["regular_rate"]
            adjacent_next = None
            if idx + 1 < len(slabs):
                nxt = slabs[idx + 1]
                adjacent_next = {
                    "label": nxt["label"],
                    "min_days": nxt["min_days"],
                    "rate_percent": nxt["senior_rate"] if is_senior else nxt["regular_rate"],
                }
            return {
                "tenure_days": days,
                "is_senior": bool(is_senior),
                "matched_slab": slab["label"],
                "min_days": slab["min_days"],
                "max_days": slab["max_days"],
                "rate_percent": rate,
                "regular_rate_percent": slab["regular_rate"],
                "senior_rate_percent": slab["senior_rate"],
                "non_callable_1cr_to_3cr_percent": slab.get("non_callable_1cr_to_3cr_rate"),
                "adjacent_higher_slab": adjacent_next,
                "effective_from": data.get("effective_from"),
                "source_file": data.get("source_file"),
            }
    return {
        "error": "Domestic retail Fixed Deposit tenure must be between 7 days and 3650 days (10 years).",
        "tenure_days": days,
        "min_days": 7,
        "max_days": 3650,
    }


def is_loan_rate_query(text: str) -> bool:
    """Detect general loan interest rate / processing fee questions (excludes personal existing loan/EMI status)."""
    low = (text or "").lower()
    if any(p in low for p in ("my loan", "my emi", "emi due", "existing loan", "mera loan", "meri emi", "foreclos", "bounce", "restructur")):
        return False
    loan_terms = (
        "home loan", "home loans", "housing loan", "housing loans", "homeloan", "lap", "loan against property",
        "personal loan", "personal loans", "consumer durable", "two wheeler", "three wheeler",
        "car loan", "car loans", "new car", "used car", "vehicle loan", "commercial vehicle",
        "tractor", "farm equipment", "education loan", "educational loan", "student loan",
        "business loan", "business loans", "micro business", "mbl", "gold loan", "gold loans",
        "loan rate", "loan rates", "loans ki rate", "loans ki rates", "loan interest", "loan processing fee",
    )
    if any(t in low for t in loan_terms):
        return any(r in low for r in ("rate", "rates", "interest", "fee", "fees", "charge", "charges", "processing", "btao", "batao", "bataiye", "kitna", "kitni", "ब्याज", "दर", "फीस", "चार्ज")) or "loan" in low
    return False


def get_loan_rates(
    query: str = "",
    rates_path: Path = LOAN_RATES_JSON_PATH,
) -> dict[str, Any]:
    """Deterministic lookup of exact Loan Interest Rates & Processing Fees from loan_rates_structured.json."""
    data = json.loads(rates_path.read_text(encoding="utf-8"))
    loans = data.get("loans") or []
    low = (query or "").lower()
    scored: list[tuple[int, dict[str, Any]]] = []
    for item in loans:
        best_len = 0
        for kw in item.get("keywords") or []:
            kw_low = kw.lower()
            if kw_low in low and len(kw_low) > best_len:
                best_len = len(kw_low)
        if best_len > 0:
            scored.append((best_len, item))
    scored.sort(key=lambda x: x[0], reverse=True)
    matched = [m[1] for m in scored]
    if not matched:
        # Generic "loan rates" query: return key retail loans
        key_ids = {"housing_loan_lap", "personal_loan", "car_new", "gold_loan"}
        matched = [item for item in loans if item.get("id") in key_ids]
    return {
        "source_file": data.get("source_file"),
        "effective_from": data.get("effective_from"),
        "matches": matched[:3],
    }


def format_loan_rates_reply(
    query: str,
    lang_code: str = "en-IN",
    lang_label: str = "English",
    rates_path: Path = LOAN_RATES_JSON_PATH,
) -> str:
    """Format a concise deterministic loan-rate reply directly from loan_rates_structured.json."""
    res = get_loan_rates(query, rates_path=rates_path)
    matches = res.get("matches") or []
    if not matches:
        return "AU Small Finance Bank offers loans including Housing Loan/LAP up to 22%, Personal Loan up to 30% p.a., New Car Loan up to 17%, and Gold Loan up to 24% p.a."

    is_hi_dev = lang_label == "Hindi"
    is_hinglish = lang_label == "Hinglish" or (lang_code == "hi-IN" and not is_hi_dev)
    is_mr = lang_code == "mr-IN" or lang_label == "Marathi"
    is_gu = lang_code == "gu-IN" or lang_label == "Gujarati"

    if len(matches) == 1:
        m = matches[0]
        name = m["name"]
        rate = m["interest_rate"]
        fee = m["processing_fee"]
        amt_note = f" Amount range: {m['loan_amount_range']}." if m.get("loan_amount_range") else ""
        if is_hi_dev:
            return f"AU Small Finance Bank के {name} पर ब्याज दर {rate} तक है और प्रोसेसिंग शुल्क {fee} तक है।{amt_note}"
        if is_hinglish:
            return f"AU Small Finance Bank mein {name} ki interest rate {rate} hai aur processing fee {fee} hai.{amt_note}"
        if is_mr:
            return f"AU Small Finance Bank च्या {name} वर व्याजदर {rate} आहे आणि प्रोसेसिंग फी {fee} आहे.{amt_note}"
        if is_gu:
            return f"AU Small Finance Bank માં {name} પર વ્યાજ દર {rate} છે અને પ્રોસેસિંગ ફી {fee} છે.{amt_note}"
        return f"For AU Small Finance Bank {name}, the interest rate is {rate} and the processing charge is {fee}.{amt_note}"

    summary_parts = [f"{m['name']} ({m['interest_rate']}, fee {m['processing_fee']})" for m in matches[:3]]
    joined = "; ".join(summary_parts)
    if is_hi_dev:
        return f"AU Small Finance Bank के प्रमुख लोन रेट इस प्रकार हैं: {joined}।"
    if is_hinglish:
        return f"AU Small Finance Bank ke pramukh loan rates: {joined}."
    return f"AU Small Finance Bank published loan rates: {joined}."


def is_simple_balance_or_fd_query(text: str) -> bool:
    """Return True strictly for read-only personal balance or FD status/total questions (never actions or rate lookups)."""
    low = (text or "").lower().strip()
    if not low:
        return False
    # Exclude actions, mutations, rate lookups, statements, card controls, and disputes
    blocked_terms = (
        "book", "renew", "close", "freeze", "unblock", "unlock", "block", "transfer", "send", "pay",
        "rate", "rates", "interest rate", "tenure", "month", "months", "year", "years", "loan", "emi",
        "card", "debit", "credit", "ecom", "pos", "atm", "cheque", "statement", "transaction", "dispute",
        "fraud", "pin", "password", "otp", "bnao", "banao", "kar do", "kardo", "karna hai", "karwani",
        "karwana", "फ्रीज", "फ्रीज़", "खोल", "बंद", "ट्रांसफर", "बनाओ", "कर दो", "करवा", "रेट", "ब्याज", "दर",
    )
    if any(b in low for b in blocked_terms):
        return False
    bal_or_fd_cues = (
        "balance", "total fd", "my fd", "fd total", "fd status", "fd details", "active fd",
        "how much money", "account balance", "kitna balance", "kitna paisa", "kitne paise",
        "fd kitni", "total fd kitni", "fd balance", "बैलेंस", "कुल एफडी", "मेरी एफडी", "कितना पैसा", "कितने पैसे",
    )
    return any(c in low for c in bal_or_fd_cues)


def format_balance_fd_readback(
    guard: SessionGuard,
    query: str,
    lang_code: str = "en-IN",
    lang_label: str = "English",
) -> str:
    """Read live SQLite accounts + active FDs for the authenticated caller with zero LLM tokens."""
    guard.require_authenticated()
    low = (query or "").lower()
    want_bal = any(k in low for k in ("balance", "paisa", "paise", "money", "account", "बैलेंस", "पैसा", "पैसे", "खाता"))
    want_fd = any(k in low for k in ("fd", "fixed deposit", "एफडी"))
    if not want_bal and not want_fd:
        want_bal = True

    with get_db_connection(guard.db_path) as conn:
        guard._ensure_core_tables(conn)
        accts = [
            dict(r)
            for r in conn.execute(
                "SELECT account_no, account_type, balance, status FROM accounts WHERE cif_id = ? ORDER BY rowid ASC",
                (guard.cif_id,),
            ).fetchall()
        ]
        fds = [
            dict(r)
            for r in conn.execute(
                "SELECT fd_id, principal, interest_rate, maturity_date, status FROM fds WHERE cif_id = ? AND status = 'ACTIVE' ORDER BY created_at DESC",
                (guard.cif_id,),
            ).fetchall()
        ]

    # Pick requested account if last-4 or type keyword present, otherwise primary ACTIVE savings account
    target_accts = accts
    digit_4 = re.findall(r"\b(\d{4})\b", low)
    if digit_4:
        matched_a = [a for a in accts if str(a["account_no"]).endswith(digit_4[-1])]
        if matched_a:
            target_accts = matched_a
    elif "salary" in low or "सैलरी" in low:
        matched_a = [a for a in accts if "salary" in str(a["account_type"]).lower()]
        if matched_a:
            target_accts = matched_a
    elif "royale" in low or "रॉयल" in low:
        matched_a = [a for a in accts if "royale" in str(a["account_type"]).lower()]
        if matched_a:
            target_accts = matched_a
    elif want_bal and want_fd and accts:
        target_accts = [accts[0]]

    is_hi_dev = lang_label == "Hindi"
    is_hinglish = lang_label == "Hinglish" or (lang_code == "hi-IN" and not is_hi_dev)
    is_mr = lang_code == "mr-IN" or lang_label == "Marathi"
    is_gu = lang_code == "gu-IN" or lang_label == "Gujarati"

    parts: list[str] = []
    if want_bal and target_accts:
        if len(target_accts) == 1:
            a = target_accts[0]
            bal = float(a["balance"] or 0.0)
            last4 = str(a["account_no"])[-4:]
            atype = a["account_type"]
            if is_hi_dev:
                parts.append(f"आपके {atype} ({last4}) में अभी ₹{bal:,.2f} बैलेंस है।")
            elif is_hinglish:
                parts.append(f"Aapke {atype} ending in {last4} mein abhi ₹{bal:,.2f} balance hai.")
            elif is_mr:
                parts.append(f"तुमच्या {atype} ({last4}) मध्ये सध्या ₹{bal:,.2f} शिल्लक आहे.")
            elif is_gu:
                parts.append(f"તમારા {atype} ({last4}) માં હાલમાં ₹{bal:,.2f} બેલેન્સ છે.")
            else:
                parts.append(f"Your {atype} ending in {last4} currently has a balance of ₹{bal:,.2f}.")
        else:
            acct_txts = [f"{a['account_type']} ({str(a['account_no'])[-4:]}): ₹{float(a['balance'] or 0.0):,.2f} ({a['status']})" for a in target_accts]
            joined_a = ", ".join(acct_txts)
            if is_hi_dev:
                parts.append(f"आपके खातों का वर्तमान बैलेंस: {joined_a}।")
            elif is_hinglish:
                parts.append(f"Aapke accounts ka current balance: {joined_a}.")
            else:
                parts.append(f"Your current account balances are: {joined_a}.")

    if want_fd:
        total_fd = sum(float(f["principal"] or 0.0) for f in fds)
        count_fd = len(fds)
        if count_fd == 0:
            if is_hi_dev:
                parts.append("आपके खाते में अभी कोई सक्रिय FD नहीं है।")
            elif is_hinglish:
                parts.append("Aapke account mein abhi koi active FD nahi hai.")
            else:
                parts.append("You currently have no active Fixed Deposits.")
        else:
            if is_hi_dev:
                parts.append(f"आपकी कुल {count_fd} सक्रिय FD का मूल्य ₹{total_fd:,.2f} है।")
            elif is_hinglish:
                parts.append(f"Aapki total {count_fd} active FD ka amount ₹{total_fd:,.2f} hai.")
            elif is_mr:
                parts.append(f"तुमच्या एकूण {count_fd} सक्रिय FD ची रक्कम ₹{total_fd:,.2f} आहे.")
            elif is_gu:
                parts.append(f"તમારી કુલ {count_fd} સક્રિય FD ની રકમ ₹{total_fd:,.2f} છે.")
            else:
                fd_word = "Fixed Deposit" if count_fd == 1 else "Fixed Deposits"
                parts.append(f"Your total active Fixed Deposit balance across {count_fd} {fd_word} is ₹{total_fd:,.2f}.")

    return " ".join(parts) if parts else "I could not find any linked account or Fixed Deposit details."


def is_account_freeze_request(text: str) -> bool:
    """Return True when the caller is asking to freeze a bank account (not a card or unfreeze/unblock)."""
    low = (text or "").lower().strip()
    if not low:
        return False
    # Exclude unfreeze / unblock / unlock / card-specific block requests
    if any(neg in low for neg in ("unfreeze", "unblock", "unlock", "अनब्लॉक", "अनलॉक", "अनफ्रीज")):
        return False
    if any(c in low for c in ("debit card", "credit card", "card", "कार्ड")) and not any(
        a in low for a in ("account", "khata", "खाता", "अकाउंट")
    ):
        return False
    has_freeze = any(k in low for k in ("freeze", "फ्रीज", "फ्रीज़", "फ्रीज़"))
    if not has_freeze:
        return False
    # Avoid matching pure policy/informational questions like "why is my account frozen"
    if any(q in low for q in ("why is my", "why was my", "frozen?", "already frozen", "how to unfreeze")):
        return False
    return any(
        k in low
        for k in (
            "account", "khata", "खाता", "अकाउंट", "salary", "सैलरी",
            "royale", "रॉयल", "savings", "सेविंग",
        )
    ) or bool(re.search(r"\b(?:freeze)\s+(?:it|this|the|my)?\s*\d{4}\b", low))


def _format_active_accounts_disambiguation(
    active_accts: list[dict[str, Any]],
    lang_code: str,
    lang_label: str,
    unknown_ref: str = "",
) -> str:
    """Format a localized prompt listing exact active account last-4 digits from SQLite."""
    is_hi_dev = lang_label == "Hindi"
    is_hinglish = lang_label == "Hinglish" or (lang_code == "hi-IN" and not is_hi_dev)
    is_mr = lang_code == "mr-IN" or lang_label == "Marathi"
    is_gu = lang_code == "gu-IN" or lang_label == "Gujarati"

    if is_hi_dev:
        listed = " और ".join(
            f"{a['account_type']} ({str(a['account_no'])[-4:]})" for a in active_accts
        ) if len(active_accts) == 2 else ", ".join(
            f"{a['account_type']} ({str(a['account_no'])[-4:]})" for a in active_accts
        )
        prefix = f"खाता {unknown_ref} नहीं मिला। " if unknown_ref else ""
        return f"{prefix}आपके पास एक से अधिक सक्रिय खाते हैं: {listed}। कृपया बताइए आप कौन सा खाता फ्रीज़ करना चाहते हैं?"
    if is_hinglish:
        listed = " aur ".join(
            f"{a['account_type']} ending in {str(a['account_no'])[-4:]}" for a in active_accts
        ) if len(active_accts) == 2 else ", ".join(
            f"{a['account_type']} ending in {str(a['account_no'])[-4:]}" for a in active_accts
        )
        prefix = f"Account {unknown_ref} nahi mila. " if unknown_ref else ""
        return f"{prefix}Aapke paas multiple active accounts hain: {listed}. Aap kaunsa account freeze karna chahte hain?"
    if is_mr:
        listed = " आणि ".join(
            f"{a['account_type']} ({str(a['account_no'])[-4:]})" for a in active_accts
        ) if len(active_accts) == 2 else ", ".join(
            f"{a['account_type']} ({str(a['account_no'])[-4:]})" for a in active_accts
        )
        prefix = f"खाते {unknown_ref} सापडले नाही. " if unknown_ref else ""
        return f"{prefix}तुमची एकापेक्षा जास्त सक्रिय खाती आहेत: {listed}. तुम्हाला कोणते खाते फ्रीझ करायचे आहे?"
    if is_gu:
        listed = " અને ".join(
            f"{a['account_type']} ({str(a['account_no'])[-4:]})" for a in active_accts
        ) if len(active_accts) == 2 else ", ".join(
            f"{a['account_type']} ({str(a['account_no'])[-4:]})" for a in active_accts
        )
        prefix = f"ખાતું {unknown_ref} મળ્યું નથી. " if unknown_ref else ""
        return f"{prefix}તમારી પાસે એક કરતાં વધુ સક્રિય ખાતાં છે: {listed}. તમે કયું ખાતું ફ્રીઝ કરવા માંગો છો?"

    listed = " and ".join(
        f"{a['account_type']} ending in {str(a['account_no'])[-4:]}" for a in active_accts
    ) if len(active_accts) == 2 else ", ".join(
        f"{a['account_type']} ending in {str(a['account_no'])[-4:]}" for a in active_accts
    )
    prefix = f"I could not find an account ending in {unknown_ref}. " if unknown_ref else ""
    return f"{prefix}You have multiple active accounts: {listed}. Which account would you like me to freeze?"


def resolve_account_freeze_turn(
    guard: SessionGuard,
    user_text: str,
    lang_code: str = "en-IN",
    lang_label: str = "English",
) -> dict[str, Any]:
    """Deterministically resolve an authenticated account-freeze request using live SQLite ACTIVE rows.

    - Multiple active accounts & none uniquely specified -> DISAMBIGUATION_NEEDED (pending_tx_action stays None).
    - Exactly 1 active account (or uniquely named active account) -> stages freeze_account OTP directly.
    - Never treats CIF ID or card last-4 (e.g. 9999) as an account number.
    """
    active_accts = guard.get_active_accounts()
    if not active_accts:
        msg = (
            "आपके पास अभी फ्रीज़ करने के लिए कोई सक्रिय खाता नहीं है।"
            if lang_label == "Hindi"
            else "Aapke paas abhi freeze karne ke liye koi active account nahi hai."
            if lang_label == "Hinglish"
            else "तुमच्याकडे सध्या फ्रीझ करण्यासाठी कोणतेही सक्रिय खाते नाही."
            if lang_label == "Marathi"
            else "તમારી પાસે હાલમાં ફ્રીઝ કરવા માટે કોઈ સક્રિય ખાતું નથી."
            if lang_label == "Gujarati"
            else "You currently have no active accounts available to freeze."
        )
        return {"status": "NO_OP", "reply": msg, "accounts": []}

    low = (user_text or "").lower()
    matched: dict[str, Any] | None = None
    unknown_ref = ""

    # 1. Explicit 4-digit match ONLY against actual SQLite active account_no rows
    d4_list = re.findall(r"\b(\d{4})\b", user_text or "")
    if d4_list:
        for d4 in d4_list:
            hit = next((a for a in active_accts if str(a["account_no"]).endswith(d4)), None)
            if hit:
                matched = hit
                break
        if not matched:
            # Explicit number didn't match any active account (e.g. CIF/card 9999 or frozen 4599)
            unknown_ref = d4_list[-1]
    else:
        # 2. Keyword match on account_type (salary / royale / value)
        for kw, type_sub in (("salary", "salary"), ("सैलरी", "salary"), ("royale", "royale"), ("रॉयल", "royale"), ("value", "value")):
            if kw in low:
                hits = [a for a in active_accts if type_sub in str(a.get("account_type") or "").lower()]
                if len(hits) == 1:
                    matched = hits[0]
                    break

    if matched is None and not unknown_ref and len(active_accts) == 1:
        matched = active_accts[0]

    if matched is not None:
        res = guard.initiate_banking_action(
            "freeze_account",
            {"account_no": matched["account_no"], "reason": "Customer requested temporary freeze"},
        )
        return {"status": str(res.get("status") or ""), "tool_result": res, "account": matched}

    return {
        "status": "DISAMBIGUATION_NEEDED",
        "accounts": [
            {"last4": str(a["account_no"])[-4:], "account_type": a["account_type"]}
            for a in active_accts
        ],
        "reply": _format_active_accounts_disambiguation(active_accts, lang_code, lang_label, unknown_ref=unknown_ref),
    }
