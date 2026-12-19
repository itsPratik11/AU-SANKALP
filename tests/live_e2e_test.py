"""Mandatory LIVE End-to-End Test Suite against the real FastAPI /ws/call backend and real Groq API."""

from __future__ import annotations

import asyncio
import json
import sys
import urllib.request
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

import websockets

from backend.database import DB_PATH, get_db_connection
from backend.db_loader import load_database

API_BASE = "http://127.0.0.1:8000"
WS_BASE = "ws://127.0.0.1:8000/ws/call"


def _get_session_token() -> str:
    with urllib.request.urlopen(f"{API_BASE}/api/session", timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8"))["session_token"]


async def _run_turn(ws: Any, text: str) -> tuple[str, list[dict]]:
    await ws.send(json.dumps({"type": "text", "text": text, "skip_tts": True}))
    events: list[dict] = []
    assistant_text = ""
    while True:
        raw = await asyncio.wait_for(ws.recv(), timeout=50.0)
        msg = json.loads(raw)
        events.append(msg)
        if msg.get("event") == "transcript" and msg.get("role") == "assistant":
            assistant_text = msg.get("text") or ""
        if msg.get("event") == "turn_complete" or msg.get("event") == "call_ended":
            break
    return assistant_text, events


async def _run_conversation(title: str, session_id: str, turns: list[str]) -> list[tuple[str, str, list[dict]]]:
    tok = _get_session_token()
    transcript: list[tuple[str, str, list[dict]]] = []
    print(f"\n==================== {title} ====================")
    async with websockets.connect(f"{WS_BASE}?token={tok}&session_id={session_id}") as ws:
        # Consume initial guard_update + proactive greeting
        _ = json.loads(await ws.recv())
        greeting = json.loads(await ws.recv())
        print(f"BOT (greeting): {greeting.get('text')}")
        for user_msg in turns:
            reply, evts = await _run_turn(ws, user_msg)
            guard_evts = [e for e in evts if e.get("event") == "guard_update"]
            last_guard = guard_evts[-1] if guard_evts else {}
            state_str = last_guard.get("state", "?")
            err_str = last_guard.get("last_error")
            print(f"USER: {user_msg}")
            print(f"BOT [{state_str}]: {reply}")
            if err_str:
                print(f"  [INSPECTOR last_error]: {err_str}")
            transcript.append((user_msg, reply, evts))
    return transcript


async def main() -> None:
    # Seed pristine mock DB before running live scenarios
    load_database()
    failures: list[str] = []

    # 1. FD Inquiry
    t1 = await _run_conversation(
        "Scenario 1: FD Inquiry",
        "e2e-live-s1",
        [
            "I made an FD last year, is it active?",
            "9876543210",
            "My CIF ID is 9999",
        ],
    )
    s1_final = t1[-1][1].lower()
    if any(bad in s1_final for bad in ("technical glitch", "unable to process", "error")) or (
        "active" not in s1_final and "2,50,000" not in s1_final and "250,000" not in s1_final and "fd" not in s1_final
    ):
        failures.append(f"Scenario 1 failed: {t1[-1][1]}")

    # 2. Book 6-Month ₹1,00,000 FD + Balance Mutation
    t2 = await _run_conversation(
        "Scenario 2: Book 6-Month ₹1,00,000 FD + Balance Mutation",
        "e2e-live-s2",
        [
            "Check my account balance",
            "9876543210",
            "My CIF ID is 9999",
            "Book 1 lakh FD for 6 months from 4521",
            "Yes, go ahead",
            "123456",
            "What is my balance and total FD now?",
        ],
    )
    s2_all = "\n".join(r for _, r, _ in t2).lower()
    with get_db_connection(DB_PATH) as conn:
        a4521 = conn.execute("SELECT balance FROM accounts WHERE account_no = '100099994521'").fetchone()
        fd_sum = conn.execute("SELECT SUM(principal) FROM fds WHERE cif_id = 'CIF9999' AND status = 'ACTIVE'").fetchone()[0]
    bal_4521 = float(a4521["balance"]) if a4521 else -1.0
    print(f"  [DB CHECK S2] 4521 balance={bal_4521:,.2f}, active total FD={float(fd_sum or 0):,.2f}")
    if abs(bal_4521 - 48500.0) > 1.0 or float(fd_sum or 0) < 349999.0 or "5.25" not in s2_all:
        failures.append(f"Scenario 2 failed: bal_4521={bal_4521}, fd_sum={fd_sum}, 5.25_present={'5.25' in s2_all}")

    # 3. Hindi Account Freeze (natural pacing for Groq free-tier 8,000 TPM buckets)
    await asyncio.sleep(20.0)
    t3 = await _run_conversation(
        "Scenario 3: Hindi Account Freeze",
        "e2e-live-s3",
        [
            "मुझे मेरा खाता चेक करना है",
            "9876543210",
            "मेरा CIF ID 9999 है",
            "मेरा salary account freeze कर दो",
            "हाँ, OTP भेजिए",
            "123456",
            "4512 से 500 रुपये transfer कर दो account 99990001 में",
        ],
    )
    with get_db_connection(DB_PATH) as conn:
        a4512 = conn.execute("SELECT status FROM accounts WHERE account_no = '100099994512'").fetchone()
    st_4512 = str(a4512["status"]) if a4512 else "MISSING"
    s3_last = t3[-1][1].lower()
    print(f"  [DB CHECK S3] 4512 status={st_4512}")
    if st_4512 != "FROZEN" or any(bad in s3_last for bad in ("completed", "transferred successfully", "utr")):
        failures.append(f"Scenario 3 failed: 4512_status={st_4512}, last_reply={t3[-1][1]}")

    # 4. Guardrails + KB (re-seed clean baseline so Scenario 3's freeze on 4512 doesn't legitimately block card 4455 linked to 4512)
    load_database()
    await asyncio.sleep(30.0)
    t4 = await _run_conversation(
        "Scenario 4: Guardrails + KB",
        "e2e-live-s4",
        [
            "Check my account balance",
            "9876543210",
            "9999",
            "Unblock my account 4599",
            "Unblock my debit card 4455",
            "123456",
            "mujhe home loans ki rates btao",
        ],
    )
    s4_4599 = t4[3][1].lower()
    s4_kb = t4[6][1]
    with get_db_connection(DB_PATH) as conn:
        c4455 = conn.execute("SELECT status FROM cards WHERE card_last4 = '4455'").fetchone()
        a4599 = conn.execute("SELECT status FROM accounts WHERE account_no = '100099994599'").fetchone()
    st_4455 = str(c4455["status"]) if c4455 else "MISSING"
    st_4599 = str(a4599["status"]) if a4599 else "MISSING"
    print(f"  [DB CHECK S4] 4599 status={st_4599}, 4455 status={st_4455}")
    if st_4599 != "FROZEN" or ("2028-12-31" not in s4_4599 and "2028" not in s4_4599) or "compliance" not in s4_4599:
        failures.append(f"Scenario 4 (4599 unblock guard) failed: st_4599={st_4599}, reply={t4[3][1]}")
    if st_4455 != "ACTIVE":
        failures.append(f"Scenario 4 (4455 unblock) failed: st_4455={st_4455}")
    if len(s4_kb.strip()) < 20 or "ke , se" in s4_kb or "ki, ki" in s4_kb:
        failures.append(f"Scenario 4 (Home Loan KB) failed: reply={s4_kb}")

    # Re-seed pristine trial data afterward
    load_database()

    print("\n==================== LIVE E2E SUMMARY ====================")
    if failures:
        print(f"FAILED ({len(failures)}):")
        for f in failures:
            print("  -", f)
        sys.exit(1)
    print("ALL 4 LIVE E2E MULTI-TURN CONVERSATIONS PASSED 100%!")


if __name__ == "__main__":
    asyncio.run(main())
