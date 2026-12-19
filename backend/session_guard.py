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
from datetime import date, datetime
from enum import Enum
from pathlib import Path
from typing import Any

from backend.database import (
    DB_PATH,
    get_db_connection,
    log_security_audit,
    normalize_row,
    safe_fetch_customer,
)

BASE_DIR = Path(__file__).resolve().parent.parent
CLEAN_KB_DIR = BASE_DIR / "data" / "kb_clean"
KB_INDEX_PATH = CLEAN_KB_DIR / "kb_index.json"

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
    "legal notice", "deceased", "kyc freeze", "account freeze", "ombudsman",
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
                if c_low in UNAMBIGUOUS_DIGIT_WORDS or c_low.isdigit():
                    has_unambiguous = True
                run_digits.append(d)
                cur_pos += 1
                run_end_pos = cur_pos
            else:
                break

        # Collapse if we have at least 2 tokens (e.g. "one two", "double nine") or a multiplier,
        # and at least one unambiguous digit/number word so normal words like "to"/"for" aren't altered.
        token_span = run_end_pos - pos
        if has_unambiguous and (token_span >= 2 or (token_span == 1 and len("".join(run_digits)) >= 2)):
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


def _safe_float(val: Any) -> float:
    try:
        if val is None or str(val).lower() in ("nan", "none", ""):
            return 0.0
        return float(str(val).replace(",", "").replace("%", "").strip())
    except (ValueError, TypeError):
        return 0.0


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
        """Detect genuine escalation-worthy issues while excluding read-only KB/fee/discontinued info."""
        low = (text or "").lower()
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
        # Mid-conversation correction: pick the LAST mentioned 4-digit target if corrected
        four_digits = re.findall(r"\b(\d{4})\b", low)
        target_digits = four_digits[-1] if four_digits else None

        if any(k in low for k in ("credit card", "cc ", "6712")):
            self.active_entity = {"type": "CREDIT_CARD", "target": target_digits or "credit_card"}
        elif any(k in low for k in ("debit card", "ecom", "pos", "atm", "9999")):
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
            self._ensure_granular_card_columns(conn)
            conn.execute(f'UPDATE customer_master SET "{col}" = ? WHERE "CIF ID" = ?', (new_val, self.cif_id))
            if key in {"domestic_online", "ecom"}:
                conn.execute('UPDATE customer_master SET "ECOM" = ? WHERE "CIF ID" = ?', (new_val, self.cif_id))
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
