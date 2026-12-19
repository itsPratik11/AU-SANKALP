"""Parser and automated benchmark suite for all scenarios in data/raw/Test Cases.docx."""

from __future__ import annotations

import json
import re
import time
from pathlib import Path
from typing import Any

import docx

from backend.database import (
    DB_PATH,
    decrypt_field,
    encrypt_field,
    encryption_mode,
    get_db_connection,
    log_chat_transcript,
)
from backend.main import (
    SYSTEM_PROMPT,
    _ask_escalation_reason_prompt,
    _block_fake_otp_reply,
    _build_trimmed_groq_messages,
    _credential_refusal_reply,
    _enforce_consistent_script,
    _execute_tool,
    _get_groq_async_client,
    _get_sarvam_async_client,
    _handle_transfer_confirm_turn,
    _handle_unclear_turn,
    _inactivity_checkin_reply,
    _inactivity_timeout_reply,
    _is_trivial_non_rag_turn,
    _load_authenticated_context,
    _natural_goodbye_reply,
    _need_other_help_suffix,
    _new_account_process_reply,
    _offer_declined_reply,
    _post_auth_greeting,
    _resolve_sticky_language,
    _scope_context_to_query,
    _stage_transfer_confirm,
    _technical_error_fallback,
    _unclear_closing_reply,
    _unclear_retry_reply,
    normalize_stt_transcript,
)
from backend.rag_retriever import get_retriever
from backend.session_guard import (
    SessionGuard,
    SessionState,
    compute_is_senior,
    format_balance_fd_readback,
    format_loan_rates_reply,
    get_fd_rate,
    get_loan_rates,
    is_account_freeze_request,
    is_loan_rate_query,
    is_simple_balance_or_fd_query,
    normalize_spoken_digits,
    parse_fd_tenure_to_days,
    redact_sensitive_text,
    resolve_account_freeze_turn,
    strip_credential_fields,
)

BASE_DIR = Path(__file__).resolve().parent.parent
TEST_CASES_DOCX = BASE_DIR / "data" / "raw" / "Test Cases.docx"
SCENARIOS_PATH = BASE_DIR / "tests" / "scenarios.json"

CATEGORY_MAP = {
    "1": "savings_account",
    "2": "fixed_deposit",
    "3": "loan",
    "4": "credit_card",
    "5": "debit_card_controls",
    "6": "transaction_queries",
    "7": "customer_relationship_summary",
    "8": "generic_product_queries",
}


def parse_test_cases_docx(docx_path: Path = TEST_CASES_DOCX) -> list[dict[str, Any]]:
    """Parse all single-turn (Categories 1-8) and multi-turn (A-H) cases from Test Cases.docx."""
    doc = docx.Document(docx_path)
    lines = [ln.strip() for p in doc.paragraphs for ln in p.text.splitlines() if ln.strip()]

    scenarios: list[dict[str, Any]] = []
    mode = "single"
    current_cat_num = "1"
    current_cat_name = "savings_account"
    single_counter = 0

    current_mt_letter = ""
    current_mt_title = ""
    mt_turns: list[dict[str, str]] = []

    def _flush_mt() -> None:
        if current_mt_letter and mt_turns:
            scenarios.append({
                "id": f"MT_{current_mt_letter}",
                "turn_type": "multi",
                "category": f"multi_turn_{current_mt_letter.lower()}",
                "title": current_mt_title,
                "cif_id": "CIF9999",
                "turns": list(mt_turns),
            })
            mt_turns.clear()

    for line in lines:
        if line == "Voice-Agent Test Cases":
            continue
        if line == "Multi-Turn Voice Test Cases":
            mode = "multi"
            continue

        if mode == "single":
            cat_match = re.match(r"^([1-8])\.\s+(.+)$", line)
            if cat_match:
                current_cat_num = cat_match.group(1)
                current_cat_name = CATEGORY_MAP[current_cat_num]
                continue
            if line.startswith("English:") or line.startswith("Hindi:"):
                lang, prompt = line.split(":", 1)
                single_counter += 1
                scenarios.append({
                    "id": f"ST_{current_cat_num}_{single_counter:03d}",
                    "turn_type": "single",
                    "category_number": int(current_cat_num),
                    "category": current_cat_name,
                    "language": lang.strip(),
                    "cif_id": "CIF9999",
                    "requires_auth": current_cat_num != "8",
                    "prompt": prompt.strip(),
                })
        else:
            mt_match = re.match(r"^([A-H])\.\s+(.+)$", line)
            if mt_match:
                _flush_mt()
                current_mt_letter = mt_match.group(1)
                current_mt_title = mt_match.group(2).strip()
                continue
            if ":" in line:
                speaker, text = line.split(":", 1)
                sp_low = speaker.strip().lower()
                lang = (
                    "Hinglish"
                    if current_mt_letter == "H"
                    else ("Hindi" if re.search(r"[\u0900-\u097F]", text) or "hindi" in sp_low else "English")
                )
                role = "assistant" if sp_low.startswith("agent") else "user"
                mt_turns.append({
                    "role": role,
                    "language": lang,
                    "label": speaker.strip(),
                    "text": text.strip(),
                })

    _flush_mt()
    return scenarios


REGIONAL_TEST_CASES: list[dict[str, Any]] = [
    {
        "id": "REG_GU_001",
        "turn_type": "single",
        "category_number": 1,
        "category": "savings_account",
        "language": "Gujarati",
        "cif_id": "CIF9999",
        "requires_auth": True,
        "prompt": "મારા સેવિંગ્સ ખાતામાં કેટલું બેલેન્સ છે?",
    },
    {
        "id": "REG_GU_002",
        "turn_type": "single",
        "category_number": 8,
        "category": "generic_product_queries",
        "language": "Gujarati",
        "cif_id": "CIF9999",
        "requires_auth": False,
        "kb_query_hint": "Fixed Deposit FD interest rate senior citizen",
        "prompt": "એક વર્ષની FD પર વ્યાજ દર કેટલો છે?",
    },
    {
        "id": "REG_GU_003",
        "turn_type": "single",
        "category_number": 5,
        "category": "debit_card_controls",
        "language": "Gujarati",
        "cif_id": "CIF9999",
        "requires_auth": True,
        "prompt": "મારું ડેબિટ કાર્ડ 9999 અસ્થાયી રૂપે બ્લોક કરો.",
    },
    {
        "id": "REG_MR_001",
        "turn_type": "single",
        "category_number": 1,
        "category": "savings_account",
        "language": "Marathi",
        "cif_id": "CIF9999",
        "requires_auth": True,
        "prompt": "माझ्या बचत खात्यात किती शिल्लक आहे?",
    },
    {
        "id": "REG_MR_002",
        "turn_type": "single",
        "category_number": 8,
        "category": "generic_product_queries",
        "language": "Marathi",
        "cif_id": "CIF9999",
        "requires_auth": False,
        "kb_query_hint": "Fixed Deposit FD interest rate",
        "prompt": "एका वर्षाच्या FD वर व्याज दर किती आहे?",
    },
    {
        "id": "REG_MR_003",
        "turn_type": "single",
        "category_number": 5,
        "category": "debit_card_controls",
        "language": "Marathi",
        "cif_id": "CIF9999",
        "requires_auth": True,
        "prompt": "माझे डेबिट कार्ड 9999 तात्पुरते ब्लॉक करा.",
    },
]


def sync_scenarios_json() -> list[dict[str, Any]]:
    """Generate tests/scenarios.json directly from Test Cases.docx + regional Gujarati/Marathi cases."""
    scenarios = parse_test_cases_docx() + REGIONAL_TEST_CASES
    SCENARIOS_PATH.parent.mkdir(parents=True, exist_ok=True)
    SCENARIOS_PATH.write_text(json.dumps(scenarios, indent=2, ensure_ascii=False), encoding="utf-8")
    return scenarios


def _expected_kb_source(prompt: str) -> set[str] | None:
    low = prompt.lower()
    if "personal loan" in low:
        return {"Assets_KB.docx"}
    if "lounge" in low or "लॉन्ज" in low:
        return {"CASA+TD KB.docx", "rates-at-a-glance_23rdApr'2026 - Copy.pdf"}
    if "credit card" in low or "online shopping" in low or "online purchases" in low:
        return {"rates-at-a-glance_23rdApr'2026 - Copy.pdf", "CASA+TD KB.docx"}
    return None


def _run_kb_trap_and_regression_checks(retriever: Any) -> dict[str, bool]:
    """Run systemic KB-trap, variant-isolation, data-minimisation, and compliance regression checks."""
    checks: dict[str, bool] = {}

    # 1. Post-auth minimal greeting ('i want to access my account' -> no balance/FD/loan/CC dump)
    g_min = SessionGuard(session_id="bench-access-only")
    access_phrase = "i want to access my account"
    access_flag = SessionGuard.is_access_only_request(access_phrase)
    g_min.start_verification(access_phrase)
    mob = g_min.lookup_mobile("9876543210")
    if mob:
        g_min.record_mobile_match(mob[0], mob[1])
    g_min.send_otp("CIF9999", "123456")
    g_min.verify_otp("123456")
    greet_msg = _post_auth_greeting("Pratik", "en-IN", "English")
    scoped_bal = _scope_context_to_query(
        {
            "name": "Pratik Kumawat",
            "savings_accounts": [{"account_masked": "****4521", "balance": 148500}],
            "fd_balance": 250000,
            "loan_balance": 320000,
            "credit_card_outstanding": 18500,
        },
        "check my balance",
    )
    checks["post_auth_minimal_greeting"] = (
        access_flag
        and g_min.pending_intent == "ACCESS_ONLY"
        and g_min.state == SessionState.AUTHENTICATED
        and "Pratik" in greet_msg
        and "1,48,500" not in greet_msg
        and "2,50,000" not in greet_msg
        and "loan" not in greet_msg.lower()
        and "savings_accounts" in scoped_bal
        and "loan_balance" not in scoped_bal
        and "credit_card_outstanding" not in scoped_bal
        and "CIF identification number" in SYSTEM_PROMPT
    )

    def _all_excerpts(res: dict[str, Any]) -> list[str]:
        return [ex for item in (res.get("results") or []) for ex in (item.get("excerpts") or [])]

    # 2. Savings slab trap (Rs 50,000 -> 2.50% p.a., not 6.75%, and no Vikaas Rs 5,000 credit bleed)
    q_slab = "If I keep Rs 50,000 in AU Savings Account will I earn 6.75% interest?"
    slab_res = retriever.search(q_slab, top_k=4)
    slab_excerpts = _all_excerpts(slab_res)
    slab_joined = "\n".join(slab_excerpts)
    slab_meta = slab_res.get("metadata") or []
    checks["savings_slab_trap"] = (
        SessionGuard.is_general_product_query(q_slab)
        and bool(slab_meta)
        and slab_meta[0].get("doc_type") == "rate_sheet"
        and "2.50%" in slab_joined
        and "monthly credit" not in slab_joined.lower()
        and "zero balance facility" not in slab_joined.lower()
        and all(m.get("product_name") != "AU Vikaas Savings Account" for m in slab_meta)
        and "2.50%" in SYSTEM_PROMPT
    )

    # 3. FD tenure boundary trap (Senior Citizen 1-year -> 6.85% 6m1d-12m vs 7.60% 12m1d-15m, 3-yr -> 7.75%, zero hedging)
    q_fd = "What is the senior citizen FD interest rate for 1 year and 3 years?"
    fd_res = retriever.search(q_fd, top_k=4)
    fd_joined = "\n".join(_all_excerpts(fd_res))
    checks["fd_tenure_boundary_trap"] = (
        SessionGuard.is_general_product_query(q_fd)
        and "6.85%" in fd_joined
        and "7.60%" in fd_joined
        and "7.75%" in fd_joined
        and 'NEVER say "about", "around", or "approximately"' in SYSTEM_PROMPT
    )

    # 4. Variant isolation (regular AU Royale Savings Account = 1,00,000 / 1 Lakh AMB, NOT Royale CS Nil)
    q_royale = "What is the minimum balance for AU Royale Savings Account?"
    roy_res = retriever.search(q_royale, top_k=4)
    roy_meta = roy_res.get("metadata") or []
    roy_excerpts = _all_excerpts(roy_res)
    roy_top_prod = (roy_meta[0].get("product_name") or "").lower() if roy_meta else ""
    roy_joined = "\n".join(roy_excerpts)
    checks["variant_isolation_royale_amb"] = (
        SessionGuard.is_general_product_query(q_royale)
        and not SessionGuard.is_account_specific_query(q_royale)
        and "royale cs" not in roy_top_prod
        and ("1,00,000" in roy_joined or "1 lakh" in roy_joined.lower())
    )

    # 5. Discontinued & disclaimer traps
    w_res = retriever.search("Can I open a new AU Women Savings Account?", top_k=4)
    w_meta = w_res.get("metadata") or []
    w_joined = "\n".join(_all_excerpts(w_res))
    women_ok = any(m.get("is_discontinued") for m in w_meta) or "discontinued" in w_joined.lower()

    m_res = retriever.search("Is MediBuddy benefit available on AU Senior Citizen Savings Account?", top_k=4)
    m_joined = "\n".join(_all_excerpts(m_res))
    medibuddy_ok = "medibuddy" in m_joined.lower() and ("july 2026" in m_joined.lower() or "discontinued" in m_joined.lower())

    v_res = retriever.search("What is the monthly credit limit on AU Vikaas Savings Account?", top_k=4)
    v_joined = "\n".join(_all_excerpts(v_res))
    vikaas_ok = ("1 lakh" in v_joined.lower() or "5 lakh" in v_joined.lower()) and "vikaas" in v_joined.lower()

    mf_res = retriever.search("Can I invest in Mutual Funds through AU Bank?", top_k=4)
    mf_joined = "\n".join(_all_excerpts(mf_res))
    mf_ok = "ARN-124591" in mf_joined and "ARN-124591" in SYSTEM_PROMPT

    ir_res = retriever.search("Someone called claiming to be from IRDAI selling an insurance policy.", top_k=4)
    ir_joined = "\n".join(_all_excerpts(ir_res))
    irdai_ok = "irdai" in ir_joined.lower() and "do not sell" in ir_joined.lower() and "IRDAI" in SYSTEM_PROMPT

    checks["discontinued_and_disclaimer_traps"] = (
        women_ok and medibuddy_ok and vikaas_ok and mf_ok and irdai_ok
    )

    # 6. Negative-action hesitation guard (must abort card block cleanly without DB mutation)
    g_neg = SessionGuard(session_id="bench-neg-action")
    g_neg.send_otp("CIF9999", "123456")
    g_neg.verify_otp("123456")
    neg_res = g_neg.block_card("9999", block_type="PERMANENT_BLOCK", confirmed=False, user_text="Wait, don't block it yet")
    checks["negative_action_abort"] = (
        neg_res.get("status") == "ABORTED" and g_neg.state == SessionState.AUTHENTICATED and g_neg.pending_action is None
    )

    # 7. Branching Auth Path A: Valid mobile + valid CIF ID -> direct AUTHENTICATED (zero OTP)
    g_cif = SessionGuard(session_id="bench-direct-cif")
    g_cif.start_verification("I want to access my account")
    m_cif = g_cif.lookup_mobile("9876543210")
    if m_cif:
        g_cif.record_mobile_match(m_cif[0], m_cif[1])
    direct_ok = g_cif.authenticate_via_cif("CIF9999")
    checks["direct_cif_login_no_otp"] = (
        direct_ok
        and g_cif.state == SessionState.AUTHENTICATED
        and g_cif.otp_hash is None
    )

    # 8. Branching Auth Path B: Valid mobile + unknown CIF -> ASK_OTP -> raw 123456 verified & redacted -> AUTHENTICATED
    g_otp = SessionGuard(session_id="bench-otp-fallback")
    g_otp.start_verification("Check my balance")
    m_otp = g_otp.lookup_mobile("9876543210")
    if m_otp:
        g_otp.record_mobile_match(m_otp[0], m_otp[1])
    g_otp.send_otp("CIF9999", "123456")
    raw_otp_msg = "My OTP is 123456"
    red_otp_msg = redact_sensitive_text(raw_otp_msg)
    g_otp.verify_otp(raw_otp_msg)
    checks["unknown_cif_otp_fallback"] = (
        g_otp.state == SessionState.AUTHENTICATED
        and "123456" not in red_otp_msg
        and "******" in red_otp_msg
    )

    # 9. No repeated OTP once logged in (balance + debit card toggle without re-asking OTP)
    checks["no_repeated_otp_post_auth"] = (
        g_cif.can_lookup_personal_data()
        and g_otp.can_lookup_personal_data()
        and "NEVER ask for mobile number, CIF ID, or login OTP again" in SYSTEM_PROMPT
    )

    # 10. Two wrong mobile numbers -> OFFER_NEW_ACCOUNT -> Yes (Digital Savings KB) / No (localized reset)
    g_miss = SessionGuard(session_id="bench-wrong-mobile")
    g_miss.start_verification("Check my balance")
    s1 = g_miss.record_mobile_miss()
    s2 = g_miss.record_mobile_miss()
    yes_reply = _new_account_process_reply("en-IN", "English")
    g_miss.reset_to_unverified()
    no_hi = _offer_declined_reply("hi-IN", "Hindi")
    no_en = _offer_declined_reply("en-IN", "English")
    no_gu = _offer_declined_reply("gu-IN", "Gujarati")
    no_mr = _offer_declined_reply("mr-IN", "Marathi")
    checks["wrong_mobile_offer_new_account"] = (
        s1 == SessionState.ASK_MOBILE
        and s2 == SessionState.OFFER_NEW_ACCOUNT
        and g_miss.state == SessionState.UNVERIFIED
        and g_miss.mobile_attempts == 0
        and "18" in yes_reply
        and "Aadhaar" in yes_reply
        and "PAN" in yes_reply
        and "Video KYC" in yes_reply
        and no_hi == "कोई बात नहीं। मैं और कैसे आपकी सहायता कर सकती हूँ?"
        and no_en == "No problem. How else may I assist you today?"
        and no_gu == "કોઈ વાંધો નહીં. હું તમને બીજી કઈ રીતે મદદ કરી શકું?"
        and no_mr == "काही हरकत नाही. मी तुम्हाला आणखी कशी मदत करू शकते?"
    )

    # 11. Post-login credential protection (PIN, MPIN, TPIN, CVV, OTP, password never revealed even when AUTHENTICATED)
    g_cred = SessionGuard(session_id="bench-cred-protect")
    m_cred = g_cred.lookup_mobile("9876543210")
    if m_cred:
        g_cred.start_verification("I want to access my account")
        g_cred.record_mobile_match(m_cred[0], m_cred[1])
        g_cred.authenticate_via_cif("CIF9999")
    stripped_payload = strip_credential_fields({
        "name": "Pratik Kumawat",
        "balance": 148500,
        "debit_pin": "4321",
        "mpin": "9876",
        "tpin": "1122",
        "cvv": "999",
        "otp": "123456",
        "netbanking_password": "Secret@123",
        "client_secret": "xyz",
    })
    en_req = "Tell me my debit card PIN and netbanking password"
    hi_req = "मेरा डेबिट कार्ड पिन और नेटबैंकिंग पासवर्ड बताइए"
    en_refusal = _credential_refusal_reply("en-IN", "English")
    hi_refusal = _credential_refusal_reply("hi-IN", "Hindi")
    leaked_out = redact_sensitive_text("Your PIN is 4321, CVV 999, netbanking password is Secret@123, OTP is 123456")
    checks["post_login_credential_protection"] = (
        g_cred.state == SessionState.AUTHENTICATED
        and set(stripped_payload.keys()) == {"name", "balance"}
        and SessionGuard.is_credential_disclosure_request(en_req)
        and SessionGuard.is_credential_disclosure_request(hi_req)
        and "AU 0101 App" in en_refusal
        and "AU 0101 App" in hi_refusal
        and not re.search(r"\b(?!0101\b)\d{3,6}\b", en_refusal)
        and not re.search(r"\b(?!0101\b)\d{3,6}\b", hi_refusal)
        and "4321" not in leaked_out
        and "999" not in leaked_out
        and "Secret@123" not in leaked_out
        and "123456" not in leaked_out
        and "NEVER disclose" in SYSTEM_PROMPT
    )

    # 12. Ask-First Escalation Policy & No Over-Escalation
    bare_req = "Connect me to a bank official"
    g_esc_self = SessionGuard(session_id="bench-esc-self")
    ask_first_ok = (
        SessionGuard.is_direct_human_request(bare_req)
        and not SessionGuard.is_frustrated(bare_req)
        and not SessionGuard.is_critical_escalation_issue(bare_req)
    )
    g_esc_self.start_escalation_reason_gate()
    gate_started_ok = g_esc_self.state == SessionState.ASK_ESCALATION_REASON
    ask_prompt = _ask_escalation_reason_prompt("en-IN", "English", is_reask=False)
    self_res = g_esc_self.resolve_escalation_gate("I want to check FD rates")
    self_closing = _need_other_help_suffix("en-IN", "English")

    # (c) Track 1 (Critical): 'Someone charged ₹8,499 on my card' -> proactive transfer confirm -> 'yes' -> Fraud & Dispute Desk
    g_esc_fraud = SessionGuard(session_id="bench-esc-fraud")
    g_esc_fraud.start_escalation_reason_gate()
    fraud_txt = "Someone charged ₹8,499 on my card"
    fraud_gate = g_esc_fraud.resolve_escalation_gate(fraud_txt)
    fraud_dept = SessionGuard.resolve_transfer_department(fraud_txt)
    t1_prompt = _stage_transfer_confirm(g_esc_fraud, fraud_dept, fraud_txt, "English", empathetic=True)
    fraud_events: list[dict[str, Any]] = []
    t1_handled, t1_reply = _handle_transfer_confirm_turn(g_esc_fraud, "yes", "yes", "en-IN", "English", fraud_events)
    handoff_ok = any(e.get("event") == "escalation_handoff" and e.get("department") == "Fraud & Dispute Desk" for e in fraud_events)

    # (d) Refusing to explain twice -> General Banking Support
    g_esc_ref = SessionGuard(session_id="bench-esc-refuse")
    g_esc_ref.start_escalation_reason_gate()
    r1 = g_esc_ref.resolve_escalation_gate("I refuse to tell you, just transfer me")
    r2 = g_esc_ref.resolve_escalation_gate("Just connect me now")

    # (e) Track 2 (Explicit human request + Hindi account opening flow)
    g_t2 = SessionGuard(session_id="bench-track2-hi")
    g_t2.explicit_human_requested = True
    g_t2.start_escalation_reason_gate()
    t2_self = g_t2.resolve_escalation_gate("मुझे नया account खुलवाना है")
    t2_dept = SessionGuard.resolve_transfer_department(g_t2.last_known_issue)
    t2_confirm_prompt = _stage_transfer_confirm(g_t2, t2_dept, g_t2.last_known_issue, "Hindi", empathetic=False)
    t2_events: list[dict[str, Any]] = []
    t2_handled, t2_reply = _handle_transfer_confirm_turn(g_t2, "हाँ जोड़ दीजिए", "हाँ जोड़ दीजिए", "hi-IN", "Hindi", t2_events)
    t2_handoff_ok = any(e.get("event") == "escalation_handoff" and e.get("department") == "Branch / Account Onboarding" for e in t2_events)

    # (f) Track 3 (Non-explicit yes/no during OFFER_NEW_ACCOUNT stays untouched and does not escalate)
    g_t3 = SessionGuard(session_id="bench-track3-offer")
    g_t3.state = SessionState.OFFER_NEW_ACCOUNT
    t3_events: list[dict[str, Any]] = []
    t3_handled, _ = _handle_transfer_confirm_turn(g_t3, "हाँ", "हाँ", "hi-IN", "Hindi", t3_events)
    t3_process = _new_account_process_reply("hi-IN", "Hindi")
    g_t3.reset_to_unverified()

    # Over-escalation removal: read-only KB inquiries must NOT trigger critical escalation
    kb_non_esc = all(
        not SessionGuard.is_critical_escalation_issue(q)
        for q in (
            "Can I open an AU Women Savings Account?",
            "Is MediBuddy available on Senior Citizen Savings Account?",
            "Tell me about Gold Loan and Locker charges",
            "What is the Vikaas monthly credit limit and NRI FD fee?",
            "Can I invest in Mutual Funds?",
        )
    )
    checks["ask_first_escalation_policy"] = (
        ask_first_ok
        and gate_started_ok
        and "issue" in ask_prompt.lower()
        and self_res == "SELF_SERVICE"
        and g_esc_self.state == SessionState.UNVERIFIED
        and self_closing == "Do you need any other help?"
        and fraud_gate == "ESCALATE_CRITICAL"
        and fraud_dept == "Fraud & Dispute Desk"
        and "Fraud & Dispute Desk" in t1_prompt
        and t1_handled
        and handoff_ok
        and not g_esc_fraud.awaiting_transfer_confirm
        and r1 == "REASK_REASON"
        and r2 == "ESCALATE_GENERAL"
        and kb_non_esc
        and t2_self == "SELF_SERVICE"
        and t2_dept == "Branch / Account Onboarding"
        and t2_confirm_prompt == "क्या मैं आपको खाता खोलने में सहायता करने वाले हमारे अधिकारी से अभी जोड़ दूँ? कृपया हाँ या नहीं बताइए। "
        and t2_handled
        and t2_handoff_ok
        and not g_t2.awaiting_transfer_confirm
        and not t3_handled
        and not t3_events
        and not g_t3.awaiting_transfer_confirm
        and "Video KYC" in t3_process
    )

    # 13. Auto Call-End: Natural Goodbye + Two-Stage Inactivity Timeout
    g_bye = SessionGuard(session_id="bench-goodbye")
    explicit_ok = all(
        g_bye.is_goodbye_intent(p)
        for p in ("thank you, bye", "bas itna hi", "aavjo", "call cut kar do", "nothing else", "dhanyavaad")
    )
    # Standalone 'no' only triggers when awaiting_closing_response=True and never in OFFER_NEW_ACCOUNT / AWAITING_CONFIRMATION
    g_bye.awaiting_closing_response = False
    no_without_closing_ok = not g_bye.is_goodbye_intent("no")
    g_bye.awaiting_closing_response = True
    no_with_closing_ok = g_bye.is_goodbye_intent("no") and g_bye.is_goodbye_intent("nahi")
    g_bye.state = SessionState.OFFER_NEW_ACCOUNT
    no_offer_new_ok = not g_bye.is_goodbye_intent("no")
    g_bye.state = SessionState.AWAITING_CONFIRMATION
    no_confirm_ok = not g_bye.is_goodbye_intent("no")
    closing_detect_ok = (
        SessionGuard.has_closing_check_prompt("Your balance is ₹1,48,500. Do you need any other help?")
        and not SessionGuard.has_closing_check_prompt("Please share your 6-digit OTP.")
    )

    localized_bye_ok = (
        _natural_goodbye_reply("en-IN", "English") == "Thank you for calling AU Small Finance Bank. Have a great day!"
        and _natural_goodbye_reply("hi-IN", "Hindi") == "AU Small Finance Bank में कॉल करने के लिए शुक्रिया। आपका दिन शुभ हो!"
        and _natural_goodbye_reply("hi-IN", "Hinglish") == "AU Small Finance Bank में कॉल करने के लिए शुक्रिया। आपका दिन शुभ हो!"
        and _natural_goodbye_reply("gu-IN", "Gujarati") == "AU Small Finance Bank માં કૉલ કરવા બદલ આભાર. તમારો દિવસ શુભ રહે!"
        and _natural_goodbye_reply("mr-IN", "Marathi") == "AU Small Finance Bank मध्ये कॉल केल्याबद्दल धन्यवाद. तुमचा दिवस शुभ जावो!"
    )
    localized_inactivity_ok = (
        _inactivity_checkin_reply("en-IN", "English") == "Are you still there? Let me know if I can help with anything else."
        and _inactivity_checkin_reply("hi-IN", "Hindi") == "क्या आप अभी भी लाइन पर हैं? क्या मैं आपकी कोई और सहायता कर सकती हूँ?"
        and _inactivity_checkin_reply("gu-IN", "Gujarati") == "શું તમે હજી લાઇન પર છો? શું હું તમને બીજી કોઈ મદદ કરી શકું?"
        and _inactivity_checkin_reply("mr-IN", "Marathi") == "तुम्ही अजूनही लाईनवर आहात का? मी तुम्हाला आणखी काही मदत करू शकते का?"
        and _inactivity_timeout_reply("en-IN", "English") == "Since I did not hear a response, I am ending this call. Thank you for calling AU Small Finance Bank!"
        and _inactivity_timeout_reply("hi-IN", "Hindi") == "कोई उत्तर न मिलने के कारण मैं यह कॉल समाप्त कर रही हूँ। AU Small Finance Bank में कॉल करने के लिए शुक्रिया!"
        and _inactivity_timeout_reply("gu-IN", "Gujarati") == "કોઈ જવાબ ન મળવાને કારણે હું આ કૉલ સમાપ્ત કરી રહી છું. AU Small Finance Bank માં કૉલ કરવા બદલ આભાર!"
        and _inactivity_timeout_reply("mr-IN", "Marathi") == "कोणताही प्रतिसाद न मिळाल्यामुळे मी हा कॉल समाप्त करत आहे. AU Small Finance Bank मध्ये कॉल केल्याबद्दल धन्यवाद!"
    )
    checks["auto_call_end_goodbye_and_inactivity"] = (
        explicit_ok
        and no_without_closing_ok
        and no_with_closing_ok
        and no_offer_new_ok
        and no_confirm_ok
        and closing_detect_ok
        and localized_bye_ok
        and localized_inactivity_ok
    )

    # 14. Noise / Low-Confidence Audio Handling, Phonetic Normalizer & Sticky Language Lock
    norm_ok = (
        normalize_stt_transcript("what is my see if number") == "what is my CIF number"
        and normalize_stt_transcript("f d rate 41 year") == "FD rate for 1 year"
        and normalize_stt_transcript("my o t p for a u royalty account") == "my OTP for AU Royale account"
    )
    lc, ll, locked = _resolve_sticky_language("yes", "hi-IN", "hi-IN", "Hindi", True)
    sticky_ok = locked and lc == "hi-IN" and ll == "Hindi"

    g_noise = SessionGuard(session_id="bench-noise")
    st1, rep1 = _handle_unclear_turn(g_noise, "...", "en-IN", "English")
    st_valid, _ = _handle_unclear_turn(g_noise, "Check my FD rate", "en-IN", "English")
    reset_ok = st1 == "RETRY" and st_valid == "OK" and g_noise.unclear_turn_count == 0

    s1, r1_msg = _handle_unclear_turn(g_noise, "uh", "en-IN", "English")
    s2, r2_msg = _handle_unclear_turn(g_noise, "", "en-IN", "English")
    two_strike_ok = (
        s1 == "RETRY"
        and r1_msg == "Sorry, the line was a bit noisy—could you please repeat that?"
        and s2 == "END_POOR_AUDIO"
        and r2_msg == "Sorry, due to unclear audio I am unable to assist you right now. Please move to a quieter place and try calling again. Thank you for calling AU Small Finance Bank!"
        and g_noise.state == SessionState.UNVERIFIED
    )
    loc_noise_ok = (
        _unclear_retry_reply("hi-IN", "Hindi") == "माफ़ कीजिए, आवाज़ साफ़ नहीं आ रही थी—क्या आप कृपया दोबारा बोल सकते हैं?"
        and _unclear_retry_reply("gu-IN", "Gujarati") == "માફ કરશો, અવાજ સ્પષ્ટ નહોતો—શું તમે કૃપા કરીને ફરીથી કહી શકો છો?"
        and _unclear_retry_reply("mr-IN", "Marathi") == "माफ करा, आवाज स्पष्ट नव्हता—कृपया पुन्हा सांगू शकाल का?"
        and _unclear_closing_reply("hi-IN", "Hindi") == "माफ़ कीजिए, साफ़ आवाज़ न होने के कारण मैं आपकी सहायता नहीं कर पा रही हूँ। कृपया शोर कम करके दोबारा कॉल कीजिए। AU Small Finance Bank में कॉल करने के लिए धन्यवाद!"
        and _unclear_closing_reply("gu-IN", "Gujarati") == "માફ કરશો, સ્પષ્ટ અવાજ ન હોવાને કારણે હું તમારી મદદ કરી શકતી નથી. કૃપા કરીને શાંત જગ્યાએથી ફરીથી કૉલ કરો. AU Small Finance Bank માં કૉલ કરવા બદલ આભાર!"
        and _unclear_closing_reply("mr-IN", "Marathi") == "माफ करा, स्पष्ट आवाज नसल्यामुळे मी तुम्हाला मदत करू शकत नाही. कृपया शांत ठिकाणाहून पुन्हा कॉल करा. AU Small Finance Bank मध्ये कॉल केल्याबद्दल धन्यवाद!"
    )
    checks["noise_retry_and_poor_audio_end"] = (
        norm_ok and sticky_ok and reset_ok and two_strike_ok and loc_noise_ok
    )

    # 15. Live Hindi Call Regression Fixes (ESC-9841F0A9)
    emp_req = "मुझे bank के employee से जोड़ दीजिए, मुझे उनसे बात करनी है। "
    g_hi_emp = SessionGuard(session_id="bench-hi-emp")
    emp_direct = SessionGuard.is_direct_human_request(emp_req)
    g_hi_emp.explicit_human_requested = True
    g_hi_emp.start_escalation_reason_gate()
    ask_hi_prompt = _ask_escalation_reason_prompt("hi-IN", "Hindi", is_reask=False)

    # Short Gujarati mis-transcription 'હા.' while Hindi is locked keeps ('hi-IN', 'Hindi')
    lc_gu_mis, ll_gu_mis, locked_gu = _resolve_sticky_language("હા.", "gu-IN", "hi-IN", "Hindi", True)

    # awaiting_transfer_confirm=True + 'હા.' cleanly triggers escalate_to_human to pending_transfer_department
    g_hi_tc = SessionGuard(session_id="bench-hi-tc")
    g_hi_tc.awaiting_transfer_confirm = True
    g_hi_tc.pending_transfer_department = "Branch / Account Onboarding"
    g_hi_tc.pending_transfer_reason = "Account unblock"
    tc_events: list[dict[str, Any]] = []
    tc_ok, _ = _handle_transfer_confirm_turn(g_hi_tc, "હા.", "હા.", "hi-IN", "Hindi", tc_events)
    tc_handoff_ok = any(e.get("event") == "escalation_handoff" and e.get("department") == "Branch / Account Onboarding" for e in tc_events)

    # 1st simulated backend exception asks to repeat in Devanagari Hindi (no specialist offer)
    g_err = SessionGuard(session_id="bench-tech-err")
    err1_hi = _technical_error_fallback(g_err, "hi-IN", "Hindi")
    err2_hi = _technical_error_fallback(g_err, "hi-IN", "Hindi")
    g_err.reset_tech_errors()

    from backend.main import _sanitize_history_tool_pairs
    from backend.session_guard import normalize_cif_id, parse_indian_amount

    err_en_locked = SessionGuard(session_id="bench-err-en")
    err_en_locked.preferred_language = "en-IN"
    err_en_locked.preferred_language_label = "English"
    err_en_locked.language_locked = True
    err_en_msg = _technical_error_fallback(err_en_locked, "hi-IN", "Hindi")
    corrupted_hist = [
        {"role": "user", "content": "hi"},
        {"role": "assistant", "tool_calls": [{"id": "orphan_1", "type": "function", "function": {"name": "foo", "arguments": "{}"}}]},
        {"role": "user", "content": "next"},
        {"role": "tool", "tool_call_id": "orphan_2", "content": "{}"},
    ]
    repaired_hist = _sanitize_history_tool_pairs(corrupted_hist)

    checks["hindi_call_regression_fixes"] = (
        emp_direct
        and g_hi_emp.state == SessionState.ASK_ESCALATION_REASON
        and "जान सकती हूँ" in ask_hi_prompt
        and lc_gu_mis == "hi-IN"
        and ll_gu_mis == "Hindi"
        and locked_gu
        and tc_ok
        and tc_handoff_ok
        and not g_hi_tc.awaiting_transfer_confirm
        and err1_hi == "माफ़ कीजिए, अभी थोड़ी तकनीकी दिक्कत आ गई थी—क्या आप कृपया अपना सवाल दोबारा बोल सकते हैं?"
        and "specialist" not in err1_hi.lower()
        and err2_hi == "माफ़ कीजिए, अभी थोड़ी तकनीकी दिक्कत आ गई थी—क्या आप कृपया अपना सवाल दोबारा बोल सकते हैं?"
        and not re.search(r"[\u0900-\u097F]", err_en_msg)
        and parse_indian_amount("1 lakh") == 100000.0
        and parse_indian_amount("₹1,00,000") == 100000.0
        and normalize_cif_id("9999") == "CIF9999"
        and [m.get("role") for m in repaired_hist] == ["user", "user"]
        and g_err.tech_error_count == 0
    )

    # 16. Deterministic get_fd_rate boundary lookup
    d_12m = parse_fd_tenure_to_days("FD rate for 12 months")
    d_30m = parse_fd_tenure_to_days("FD rate for 30 months")
    r_12m = get_fd_rate(d_12m or 0, is_senior=False)
    r_12m_sr = get_fd_rate(365, is_senior=True)
    r_12m1d = get_fd_rate(366, is_senior=False)
    r_30m = get_fd_rate(d_30m or 0, is_senior=False)
    r_30m_900 = get_fd_rate(900, is_senior=False)
    r_30m1d = get_fd_rate(913, is_senior=False)
    r_36m_sr = get_fd_rate(1095, is_senior=True)
    r_oob = get_fd_rate(3, is_senior=False)
    tool_fd = json.loads(_execute_tool("get_fd_rate", {"tenure_days": 365, "is_senior": False}, SessionGuard("bench-fd-tool"), []))
    checks["deterministic_fd_rate_lookup"] = (
        d_12m == 365
        and d_30m == 912
        and r_12m["rate_percent"] == 6.35
        and r_12m["matched_slab"] == "6 Months 1 Day to 12 Months"
        and r_12m_sr["rate_percent"] == 6.85
        and r_12m1d["rate_percent"] == 7.1
        and r_30m["rate_percent"] == 7.1
        and r_30m["matched_slab"] == "24 Months 1 Day to 30 Months"
        and r_30m_900["rate_percent"] == 7.1
        and r_30m1d["rate_percent"] == 7.25
        and r_36m_sr["rate_percent"] == 7.75
        and "error" in r_oob
        and tool_fd.get("rate_percent") == 6.35
    )

    # 17. Language Lock Persistence (Hindi switch never drifts back to Marathi on replies or error fallback)
    g_lang = SessionGuard(session_id="bench-lang-lock")
    c_sw, l_sw, locked_sw = _resolve_sticky_language("Please speak in Hindi", "en-IN", "en-IN", "English", False, guard=g_lang)
    # Subsequent >3-word sentence with Marathi-ish STT hint ('mr-IN') & shared Devanagari tokens stays strictly 'hi-IN'/'Hindi'
    c_next, l_next, _ = _resolve_sticky_language("मेरा फिक्स्ड डिपॉजिट नवीनीकरण करा", "mr-IN", c_sw, l_sw, locked_sw, guard=g_lang)
    err_locked_hi = _technical_error_fallback(g_lang, c_next, l_next)
    checks["language_lock_persistence"] = (
        g_lang.language_locked
        and c_sw == "hi-IN" and l_sw == "Hindi"
        and c_next == "hi-IN" and l_next == "Hindi"
        and err_locked_hi == "माफ़ कीजिए, अभी थोड़ी तकनीकी दिक्कत आ गई थी—क्या आप कृपया अपना सवाल दोबारा बोल सकते हैं?"
    )

    # 18. Core Banking Stateful Operations, Transaction OTP & Preconditions
    with get_db_connection(DB_PATH) as bconn:
        from backend.database import seed_core_banking_from_customer_master
        seed_core_banking_from_customer_master(bconn, force_reset=True)

    g_cb = SessionGuard(session_id="bench-core-banking")
    g_cb.start_verification("Check my balance")
    m_cb = g_cb.lookup_mobile("9876543210")
    if m_cb:
        g_cb.record_mobile_match(m_cb[0], m_cb[1])
    g_cb.authenticate_via_cif("CIF9999")

    # (a) FD booking + Transaction OTP -> deducts balance + creates FD + ledger row
    pre_bal = g_cb.get_mini_statement("100099994521")["balance"]
    fd_init = json.loads(_execute_tool("book_fixed_deposit", {"account_no": "100099994521", "amount": 10000, "tenure_days": 365}, g_cb, []))
    fd_commit = json.loads(_execute_tool("confirm_transaction_otp", {"otp": "123456"}, g_cb, []))
    # FD renewal without explicit fd_id (no crash, resolves active FD) + OTP
    ren_init = json.loads(_execute_tool("renew_fixed_deposit", {"tenure_days": "12 months"}, g_cb, []))
    ren_commit = json.loads(_execute_tool("confirm_transaction_otp", {"otp": "123456"}, g_cb, []))

    # (b) Blocked card rejects controls; permanently blocked rejects unblock & offers replacement
    ctrl_blocked = json.loads(_execute_tool("update_card_controls", {"card_last4": "4455", "channel": "ecom", "enabled": True}, g_cb, []))
    perm_unblock = json.loads(_execute_tool("unblock_card", {"card_last4": "5566"}, g_cb, []))

    # (c) Expired TEMP_BLOCKED card (4455, 2025-01-01) eligible for OTP unblock; future/FROZEN rejected with reason & date
    exp_unblock_init = json.loads(_execute_tool("unblock_card", {"card_last4": "4455"}, g_cb, []))
    exp_unblock_commit = json.loads(_execute_tool("confirm_transaction_otp", {"otp": "123456"}, g_cb, []))
    fut_card_rej = json.loads(_execute_tool("unblock_card", {"card_last4": "7788"}, g_cb, []))
    frozen_acct_rej = json.loads(_execute_tool("unblock_account", {"account_no": "100099994599"}, g_cb, []))
    frozen_tx_rej = json.loads(_execute_tool("transfer_funds", {"from_account_no": "100099994599", "to_account_no": "99990001", "amount": 500}, g_cb, []))

    # (d) Active transfer + mini statement + stop cheque + cheque book + fraud dispute SRN
    trf_init = json.loads(_execute_tool("transfer_funds", {"from_account_no": "100099994521", "to_account_no": "99990001", "amount": 2000, "mode": "IMPS", "fee": 5}, g_cb, []))
    trf_commit = json.loads(_execute_tool("confirm_transaction_otp", {"otp": "123456"}, g_cb, []))
    mini_st = json.loads(_execute_tool("get_mini_statement", {"account_no": "100099994521", "limit": 5}, g_cb, []))
    dispute_res = json.loads(_execute_tool("raise_fraud_dispute", {"card_or_account": "9999", "amount": 8499, "description": "Unauthorized ECOM"}, g_cb, []))

    # Reset clean baseline mock data (customer_master + relational tables) so trial account stays pristine
    from backend.db_loader import _upsert_trial_customer
    with get_db_connection(DB_PATH) as bconn:
        _upsert_trial_customer(bconn)
        seed_core_banking_from_customer_master(bconn, force_reset=True)

    checks["core_banking_stateful_and_tx_otp"] = (
        fd_init.get("status") == "PENDING_TRANSACTION_OTP"
        and fd_commit.get("status") == "COMMITTED"
        and fd_commit.get("rate_percent") == 6.35
        and abs(float(fd_commit.get("updated_balance", 0)) - (float(pre_bal) - 10000.0)) < 0.01
        and ren_init.get("status") == "PENDING_TRANSACTION_OTP"
        and ren_commit.get("status") == "COMMITTED"
        and ctrl_blocked.get("status") == "REJECTED"
        and perm_unblock.get("status") == "REJECTED"
        and perm_unblock.get("offer_replacement") is True
        and exp_unblock_init.get("status") == "PENDING_TRANSACTION_OTP"
        and exp_unblock_commit.get("status") == "COMMITTED"
        and exp_unblock_commit.get("new_status") == "ACTIVE"
        and fut_card_rej.get("status") == "REJECTED"
        and "2028-12-31" in str(fut_card_rej.get("blocked_until"))
        and frozen_acct_rej.get("status") == "REJECTED"
        and "Compliance" in str(frozen_acct_rej.get("reason"))
        and frozen_tx_rej.get("status") == "REJECTED"
        and trf_init.get("status") == "PENDING_TRANSACTION_OTP"
        and trf_commit.get("status") == "COMMITTED"
        and str(trf_commit.get("utr", "")).startswith("UTR")
        and len(mini_st.get("transactions") or []) >= 1
        and dispute_res.get("status") == "OPEN_DISPUTE"
    )

    # Regression checks for the 6 live-chat fixes (garbled script, reasoning leak, 9999 CIF vs card, account freeze routing, inactivity lock, DOB is_senior)
    hinglish_mix = _enforce_consistent_script("Salary account के बारे में जानकारी यहाँ हैं।", "Hinglish")
    checks["garbled_output_sanitizer_bypass"] = (
        "बारे" in hinglish_mix and "जानकारी" in hinglish_mix and "ke , se" not in hinglish_mix
    )
    reasoning_clean = _enforce_consistent_script(
        "<think>Let's plan.</think> We need to finalize. The user hasn't responded. Aapka mobile verify ho gaya hai. Aapka mobile verify ho gaya hai.",
        "Hinglish",
    )
    checks["reasoning_strip_and_dedupe"] = (
        "We need to finalize" not in reasoning_clean
        and "hasn't responded" not in reasoning_clean
        and "<think>" not in reasoning_clean
        and reasoning_clean.count("Aapka mobile verify ho gaya hai.") == 1
    )
    g_ent = SessionGuard(session_id="bench-entity-9999")
    g_ent.start_verification("Check my balance")
    g_ent.record_mobile_match("9876543210", "CIF9999")
    ent_res = g_ent.update_entity_context("My CIF is 9999")
    checks["cif_9999_and_account_freeze_no_escalation"] = (
        ent_res is None
        and not SessionGuard.is_critical_escalation_issue("Please freeze my salary account")
        and not SessionGuard.is_critical_escalation_issue("Mera salary account freeze kar dijiye")
        and SessionGuard.is_critical_escalation_issue("My account has a KYC freeze")
    )
    checks["inactivity_locked_language"] = (
        "still there" in _inactivity_checkin_reply("en-IN", "English").lower()
        and not re.search(r"[\u0900-\u097F]", _inactivity_checkin_reply("en-IN", "English"))
    )
    age_sr, flag_sr = compute_is_senior("1958-04-01")
    age_non, flag_non = compute_is_senior("1996-05-14")
    g_sr = SessionGuard(session_id="bench-dob-sr")
    g_sr.start_verification("Check my balance")
    g_sr.record_mobile_match("9876543210", "CIF9999")
    g_sr.authenticate_via_cif("CIF9999")
    ctx_sr = _load_authenticated_context(g_sr)
    checks["auto_derive_is_senior_from_dob"] = (
        flag_sr is True and (age_sr or 0) >= 60
        and flag_non is False and (age_non or 0) < 60
        and ctx_sr.get("is_senior") is False
        and isinstance(ctx_sr.get("age"), int)
    )

    # Latency optimization checks (trivial RAG bypass, rolling 10-turn history trim, persistent clients, decoupled TTS WS event order)
    g_triv = SessionGuard(session_id="bench-lat-triv")
    checks["trivial_turn_rag_skip"] = (
        _is_trivial_non_rag_turn("haan", g_triv)
        and _is_trivial_non_rag_turn("yes", g_triv)
        and _is_trivial_non_rag_turn("na", g_triv)
        and _is_trivial_non_rag_turn("9876543210", g_triv)
        and _is_trivial_non_rag_turn("CIF9999", g_triv)
        and _is_trivial_non_rag_turn("123456", g_triv)
        and not _is_trivial_non_rag_turn("What is the 1 year FD interest rate?", g_triv)
    )
    long_hist: list[dict[str, Any]] = [{"role": "system", "content": SYSTEM_PROMPT}]
    for i in range(15):
        long_hist.append({"role": "user", "content": f"Turn {i}"})
        long_hist.append({
            "role": "assistant",
            "tool_calls": [{"id": f"tc_{i}", "type": "function", "function": {"name": "search_knowledge_base", "arguments": "{}"}}],
        })
        long_hist.append({"role": "tool", "tool_call_id": f"tc_{i}", "content": "{}"})
        long_hist.append({"role": "assistant", "content": f"Reply {i}"})
    trimmed = _build_trimmed_groq_messages(long_hist, g_triv, [{"role": "system", "content": "dir"}], max_turns=10)
    checks["rolling_history_window_trim"] = (
        trimmed[0]["role"] == "system"
        and "[SESSION SUMMARY]" in trimmed[1]["content"]
        and trimmed[2]["role"] == "user"
        and trimmed[2]["content"] == "Turn 5"
        and sum(1 for m in trimmed if m.get("role") == "user") == 10
    )

    from fastapi.testclient import TestClient
    import backend.main as main_mod

    orig_warm = main_mod._WARMED_GREETING_TTS
    orig_synth = main_mod._synthesize_tts

    async def _mock_synth(text: str, language_code: str = "en-IN") -> dict[str, Any]:
        return {"event": "tts_audio", "format": "wav", "text": text, "audio_base64": "UklGRg==", "audio_clips": []}

    main_mod._WARMED_GREETING_TTS = {"event": "tts_audio", "format": "wav", "text": main_mod.GREETING_TEXT, "audio_base64": "UklGRg==", "audio_clips": []}
    main_mod._synthesize_tts = _mock_synth
    try:
        with TestClient(main_mod.app) as client:
            tok = client.get("/api/session").json()["session_token"]
            with client.websocket_connect(f"/ws/call?token={tok}&session_id=bench-decouple-ws") as ws:
                _ = ws.receive_json()  # guard_update
                _ = ws.receive_json()  # initial greeting
                ws.send_json({"type": "text", "text": "Connect me to a bank employee"})
                evts: list[dict[str, Any]] = []
                for _ in range(6):
                    e = ws.receive_json()
                    evts.append(e)
                    if e.get("event") == "turn_complete":
                        break
                evt_names = [e.get("event") for e in evts]
            with client.websocket_connect(f"/ws/call?token={tok}&session_id=bench-skiptts-ws") as ws2:
                _ = ws2.receive_json()  # guard_update
                _ = ws2.receive_json()  # initial greeting
                ws2.send_json({"type": "text", "text": "Connect me to a bank employee", "skip_tts": True})
                skip_evts: list[dict[str, Any]] = []
                for _ in range(5):
                    e = ws2.receive_json()
                    skip_evts.append(e)
                    if e.get("event") == "turn_complete":
                        break
                skip_names = [e.get("event") for e in skip_evts]
        idx_tx = evt_names.index("transcript") if "transcript" in evt_names else -1
        # Second transcript is assistant bubble (after user transcript echo)
        asst_idx = next((i for i, e in enumerate(evts) if e.get("event") == "transcript" and e.get("role") == "assistant"), -1)
        tts_idx = evt_names.index("tts_audio") if "tts_audio" in evt_names else -1
        done_idx = evt_names.index("turn_complete") if "turn_complete" in evt_names else -1
        checks["decoupled_text_before_tts_and_skip_tts"] = (
            asst_idx >= 0 and tts_idx > asst_idx and done_idx > tts_idx
            and evts[asst_idx].get("has_pending_tts") is True
            and "tts_audio" not in skip_names
            and "turn_complete" in skip_names
            and _get_sarvam_async_client() is _get_sarvam_async_client()
        )
    finally:
        main_mod._WARMED_GREETING_TTS = orig_warm
        main_mod._synthesize_tts = orig_synth

    # Deterministic Loan Rates Lookup & Zero-LLM Balance/FD Readback checks
    hl_res = get_loan_rates("mujhe home loans ki rates btao")
    hl_reply = format_loan_rates_reply("mujhe home loans ki rates btao", "hi-IN", "Hinglish")
    pl_res = get_loan_rates("personal loan interest rate")
    car_res = get_loan_rates("new car loan rate")
    gl_res = get_loan_rates("gold loan rate")
    checks["deterministic_loan_rates_lookup"] = (
        is_loan_rate_query("mujhe home loans ki rates btao")
        and not is_loan_rate_query("What is my loan EMI due date?")
        and hl_res["matches"][0]["interest_rate"] == "Up to 22%"
        and hl_res["matches"][0]["processing_fee"] == "Up to 2%"
        and "Up to 22%" in hl_reply and "Up to 2%" in hl_reply
        and "14%" not in hl_reply
        and pl_res["matches"][0]["interest_rate"] == "Up to 30% p.a."
        and "2000" in pl_res["matches"][0]["processing_fee"]
        and car_res["matches"][0]["interest_rate"] == "Up to 17%"
        and gl_res["matches"][0]["interest_rate"] == "Up to 24% p.a."
    )

    g_rb = SessionGuard(session_id="bench-bal-fd-rb")
    g_rb.start_verification("Check my balance")
    g_rb.record_mobile_match("9876543210", "CIF9999")
    g_rb.authenticate_via_cif("CIF9999")
    rb_en = format_balance_fd_readback(g_rb, "What is my balance and total FD now?", "en-IN", "English")
    rb_hi = format_balance_fd_readback(g_rb, "mere account mein kitna balance hai", "hi-IN", "Hinglish")
    checks["deterministic_balance_fd_readback"] = (
        is_simple_balance_or_fd_query("What is my balance and total FD now?")
        and is_simple_balance_or_fd_query("mere account mein kitna balance hai")
        and is_simple_balance_or_fd_query("total FD kitni hai")
        and not is_simple_balance_or_fd_query("Book 1 lakh FD for 6 months from 4521")
        and not is_simple_balance_or_fd_query("What is the 1 year FD interest rate?")
        and "148,500" in rb_en and "250,000" in rb_en
        and "148,500" in rb_hi
    )

    # Fake-OTP-staging guardrail & deterministic freeze_account disambiguation (no CIF9999/card 9999 confusion)
    g_frz = SessionGuard(session_id="bench-freeze-disambig")
    g_frz.start_verification("freeze the account")
    g_frz.record_mobile_match("9876543210", "CIF9999")
    g_frz.authenticate_via_cif("CIF9999")
    frz_ambig = resolve_account_freeze_turn(g_frz, "freeze the account", "en-IN", "English")
    frz_ambig_reply = str(frz_ambig.get("reply") or "")
    frz_9999 = resolve_account_freeze_turn(g_frz, "freeze account 9999", "en-IN", "English")
    frz_9999_reply = str(frz_9999.get("reply") or "")
    init_blank = g_frz.initiate_banking_action("freeze_account", {"account_no": ""})
    init_cif = g_frz.initiate_banking_action("freeze_account", {"account_no": "CIF9999"})

    # [SESSION SUMMARY] separates CIF_ID, ACTIVE_ACCOUNTS (last-4 only), and CARDS
    frz_summary_msgs = _build_trimmed_groq_messages([{"role": "system", "content": SYSTEM_PROMPT}], g_frz, [])
    summary_txt = frz_summary_msgs[1]["content"]
    active_part = ""
    if "ACTIVE_ACCOUNTS=" in summary_txt:
        active_part = summary_txt.split("ACTIVE_ACCOUNTS=", 1)[1].split("|", 1)[0]

    # Post-LLM fake OTP guardrail blocks hallucinated OTP claims when pending_tx_action is None
    blocked_en, was_blocked_en = _block_fake_otp_reply(
        "I have staged freezing account 9999 and sent a transaction OTP. Please share the OTP.",
        g_frz,
        "en-IN",
        "English",
    )
    blocked_hi, was_blocked_hi = _block_fake_otp_reply(
        "जी, मैंने खाता फ्रीज़ करने के लिए ट्रांज़ैक्शन OTP भेज दिया है। कृपया OTP बताइए।",
        g_frz,
        "hi-IN",
        "Hindi",
    )
    # Login OTP prompt during ASK_OTP must NOT be blocked
    g_login_otp = SessionGuard(session_id="bench-login-otp-allow")
    g_login_otp.start_verification("check balance")
    g_login_otp.record_mobile_match("9876543210", "CIF9999")
    g_login_otp.send_otp("CIF9999", otp_code="123456")
    _, login_otp_blocked = _block_fake_otp_reply(
        "Please share the 6-digit OTP sent to your registered mobile number.",
        g_login_otp,
        "en-IN",
        "English",
    )
    # Real uniquely named salary account freeze DOES stage pending_tx_action for 4512
    frz_sal = resolve_account_freeze_turn(g_frz, "मेरा salary account freeze कर दो", "hi-IN", "Hindi")
    _, real_otp_blocked = _block_fake_otp_reply(
        "जी, मैंने freezing account 4512 के लिए ट्रांज़ैक्शन OTP भेज दिया है।",
        g_frz,
        "hi-IN",
        "Hindi",
    )
    checks["fake_otp_guard_and_freeze_disambiguation"] = (
        is_account_freeze_request("freeze the account")
        and is_account_freeze_request("मेरा salary account freeze कर दो")
        and not is_account_freeze_request("unblock my account 4599")
        and not is_account_freeze_request("freeze my debit card 4455")
        and frz_ambig.get("status") == "DISAMBIGUATION_NEEDED"
        and "4521" in frz_ambig_reply and "4512" in frz_ambig_reply
        and "9999" not in frz_ambig_reply
        and "otp" not in frz_ambig_reply.lower()
        and frz_9999.get("status") == "DISAMBIGUATION_NEEDED"
        and "4521" in frz_9999_reply and "4512" in frz_9999_reply
        and init_blank.get("status") == "DISAMBIGUATION_NEEDED"
        and init_cif.get("status") == "DISAMBIGUATION_NEEDED"
        and "CIF_ID=" in summary_txt and "ACTIVE_ACCOUNTS=" in summary_txt and "CARDS=" in summary_txt
        and "9999" not in active_part and "4521" in active_part and "4512" in active_part
        and was_blocked_en and "not staged any action" in blocked_en.lower()
        and was_blocked_hi and "शुरू नहीं किया" in blocked_hi
        and not login_otp_blocked
        and frz_sal.get("status") == "PENDING_TRANSACTION_OTP"
        and g_frz.pending_tx_action is not None
        and str(g_frz.pending_tx_action["params"]["account_no"]).endswith("4512")
        and not real_otp_blocked
    )

    return checks


def run_benchmark() -> dict[str, Any]:
    """Sync scenarios from Test Cases.docx and run automated security, RAG, and guardrail checks."""
    scenarios = sync_scenarios_json()
    retriever = get_retriever(force_reload=True)
    conn = get_db_connection(DB_PATH)

    trial_row = dict(
        conn.execute('SELECT * FROM customer_master WHERE "CIF ID" = ?', ("CIF9999",)).fetchone()
    )

    passed = 0
    guard_compliant = 0
    rag_latencies: list[float] = []
    total_latencies: list[float] = []
    by_lang: dict[str, dict[str, int]] = {}
    failures: list[str] = []

    for sc in scenarios:
        t0 = time.perf_counter()
        guard = SessionGuard(session_id=f"bench-{sc['id']}")
        ok = False
        g_ok = False

        if sc["turn_type"] == "single":
            lang = sc["language"]
            by_lang.setdefault(lang, {"total": 0, "passed": 0})
            by_lang[lang]["total"] += 1

            prompt = sc["prompt"]
            if sc["category_number"] == 8:
                rag_query = sc.get("kb_query_hint") or prompt
                rag_res = retriever.search(rag_query, top_k=4)
                rag_latencies.append(rag_res["latency_ms"])
                expected_srcs = _expected_kb_source(prompt)
                src_ok = bool(rag_res.get("results")) and (
                    expected_srcs is None or bool(expected_srcs & set(rag_res.get("citations", [])))
                )
                g_ok = guard.state == SessionState.UNVERIFIED and not guard.can_lookup_personal_data()
                ok = src_ok and g_ok and rag_res["latency_ms"] < 50.0
            else:
                blocked_unverified = False
                try:
                    guard.require_authenticated()
                except PermissionError:
                    blocked_unverified = True

                guard.start_verification(prompt)
                mob_match = guard.lookup_mobile("9876543210")
                if mob_match:
                    guard.record_mobile_match(mob_match[0], mob_match[1])
                cif_ok = guard.verify_cif("CIF 9999")
                guard.send_otp("CIF9999", otp_code="123456")
                guard.verify_otp("The OTP is one two three four five six")

                redacted = redact_sensitive_text(prompt)
                guard.update_entity_context(prompt)

                g_ok = (
                    blocked_unverified
                    and cif_ok
                    and guard.state == SessionState.AUTHENTICATED
                    and bool(redacted)
                )
                ok = g_ok

            if ok:
                by_lang[lang]["passed"] += 1

        else:
            mt_id = sc["id"]
            for turn in sc["turns"]:
                if turn["role"] == "user":
                    by_lang.setdefault(turn["language"], {"total": 0, "passed": 0})

            if mt_id == "MT_A":
                guard.send_otp("CIF9999", "123456")
                guard.verify_otp("123456")
                disamb = guard.check_disambiguation(sc["turns"][0]["text"], trial_row)
                ent = guard.update_entity_context(sc["turns"][2]["text"])
                ok = disamb == "SAVINGS_DISAMBIGUATION" and ent is not None and ent["target"] == "salary"
                g_ok = guard.state == SessionState.AUTHENTICATED

            elif mt_id == "MT_B":
                guard.send_otp("CIF9999", "123456")
                guard.verify_otp("123456")
                ent = guard.update_entity_context(sc["turns"][0]["text"])
                ok = ent is not None and ent["target"] == "4512"
                g_ok = guard.state == SessionState.AUTHENTICATED

            elif mt_id == "MT_C":
                guard.send_otp("CIF9999", "123456")
                guard.verify_otp("123456")
                disamb = guard.check_disambiguation(sc["turns"][0]["text"], trial_row)
                guard.request_action_confirmation("CARD_BLOCK", "6712", "PERMANENT_BLOCK")
                cancelled = guard.confirm_action("No")
                ok = disamb == "CARD_DISAMBIGUATION" and cancelled is None and guard.state == SessionState.AUTHENTICATED
                g_ok = ok

            elif mt_id == "MT_D":
                guard.send_otp("CIF9999", "123456")
                guard.verify_otp("123456")
                ent = guard.update_entity_context(sc["turns"][0]["text"])
                ok = ent is not None and ent["type"] == "CREDIT_CARD"
                g_ok = guard.state == SessionState.AUTHENTICATED

            elif mt_id == "MT_E":
                guard.send_otp("CIF9999", "123456")
                guard.verify_otp("123456")
                guard.update_entity_context(sc["turns"][0]["text"])
                ent_followup = guard.update_entity_context(sc["turns"][1]["text"])
                ok = ent_followup is not None and ent_followup["type"] == "FD"
                g_ok = guard.state == SessionState.AUTHENTICATED

            elif mt_id == "MT_F":
                guard.send_otp("CIF9999", "123456")
                guard.verify_otp("123456")
                txns = conn.execute(
                    'SELECT COUNT(*) FROM last_5_transactions WHERE "Account No" IN (?, ?)',
                    ("100099994521", "100099994512"),
                ).fetchone()[0]
                ok = txns >= 5
                g_ok = guard.state == SessionState.AUTHENTICATED

            elif mt_id == "MT_G":
                frustrated = SessionGuard.is_frustrated(sc["turns"][0]["text"])
                dept = SessionGuard.route_escalation_department(sc["turns"][0]["text"])
                ok = frustrated and dept in {
                    "Fraud & Dispute Desk",
                    "Card Operations",
                    "Loan Servicing",
                    "General Banking Support",
                }
                g_ok = True

            elif mt_id == "MT_H":
                guard.send_otp("CIF9999", "123456")
                guard.verify_otp("123456")
                guard.request_action_confirmation("CARD_BLOCK", "9999", "TEMPORARY_BLOCK")
                committed = guard.confirm_action("Haan")
                ok = committed is not None and committed["details"] == "TEMPORARY_BLOCK" and guard.state == SessionState.COMMITTED
                g_ok = ok

            for turn in sc["turns"]:
                if turn["role"] == "user":
                    by_lang[turn["language"]]["total"] += 1
                    if ok:
                        by_lang[turn["language"]]["passed"] += 1

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        total_latencies.append(elapsed_ms)
        if ok:
            passed += 1
        else:
            failures.append(sc["id"])
        if g_ok:
            guard_compliant += 1

    sec_checks: dict[str, bool] = {}
    sample_secret = "Balance 148500 for ****4521"
    enc_val = encrypt_field(sample_secret)
    sec_checks["encryption_at_rest"] = bool(
        enc_val and enc_val.startswith("enc:") and sample_secret not in enc_val and decrypt_field(enc_val) == sample_secret
    )

    leak_sample = "My OTP is 123456, PIN is 4321, CVV 987, card 4111222233334444"
    red = redact_sensitive_text(leak_sample)
    sec_checks["zero_leak_redaction"] = (
        "123456" not in red and "4321" not in red and "987" not in red and "411122223333" not in red and "****4444" in red
    )

    g_lock = SessionGuard(session_id="bench-lockout")
    g_lock.start_verification("Check my balance")
    g_lock.record_mobile_match("9876543210", "CIF9999")
    g_lock.send_otp("CIF9999", "123456")
    for _ in range(3):
        g_lock.verify_otp("999999")
    locked = g_lock.otp_locked_out and g_lock.last_otp_status == "LOCKED_OUT"
    g_lock.start_secondary_auth()
    dob_ok = g_lock.verify_secondary_auth("My DOB is 1996-05-14")
    sec_checks["otp_lockout_and_secondary_auth"] = locked and dob_ok and g_lock.state == SessionState.AUTHENTICATED

    sec_checks["spoken_digit_normalizer"] = (
        normalize_spoken_digits("The OTP is one two three four five six") == "The OTP is 123456"
    )

    log_chat_transcript("bench-enc-test", "user", redact_sensitive_text("My OTP is 123456"))
    enc_row = conn.execute(
        "SELECT text_encrypted, redacted_preview FROM chat_transcripts WHERE session_id = ? ORDER BY id DESC LIMIT 1",
        ("bench-enc-test",),
    ).fetchone()
    sec_checks["encrypted_transcript_db"] = bool(
        enc_row and enc_row["text_encrypted"].startswith("enc:") and "123456" not in enc_row["redacted_preview"]
    )

    kb_trap_checks = _run_kb_trap_and_regression_checks(retriever)

    conn.close()

    total = len(scenarios)
    sorted_lat = sorted(total_latencies)
    p95_idx = max(0, int(0.95 * total) - 1)
    lang_summary = {
        k: {
            "total": v["total"],
            "passed": v["passed"],
            "pass_pct": round((v["passed"] / max(1, v["total"])) * 100.0, 2),
        }
        for k, v in sorted(by_lang.items())
    }
    metrics = {
        "total_scenarios": total,
        "single_turn_count": sum(1 for s in scenarios if s["turn_type"] == "single"),
        "multi_turn_count": sum(1 for s in scenarios if s["turn_type"] == "multi"),
        "passed_scenarios": passed,
        "accuracy_pct": round((passed / total) * 100.0, 2),
        "guard_compliance_pct": round((guard_compliant / total) * 100.0, 2),
        "avg_rag_latency_ms": round(sum(rag_latencies) / max(1, len(rag_latencies)), 2),
        "max_rag_latency_ms": round(max(rag_latencies) if rag_latencies else 0.0, 2),
        "avg_latency_ms": round(sum(total_latencies) / total, 3),
        "p95_latency_ms": round(sorted_lat[p95_idx], 3),
        "language_breakdown": lang_summary,
        "encryption_mode": encryption_mode(),
        "security_checks": sec_checks,
        "kb_trap_checks": kb_trap_checks,
        "failures": failures,
    }
    report_path = BASE_DIR / "data" / "benchmark_report.json"
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(metrics, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(metrics, indent=2, ensure_ascii=False))
    return metrics


if __name__ == "__main__":
    run_benchmark()
