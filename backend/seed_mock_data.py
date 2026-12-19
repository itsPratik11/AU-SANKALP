"""Seed synthetic AU Bank mock data (Excel) and product/rate knowledge base (JSON)."""

from __future__ import annotations

import json
import random
from datetime import date, timedelta
from pathlib import Path

import pandas as pd

from backend.database import DB_PATH, ensure_runtime_tables, get_db_connection, seed_core_banking_from_customer_master

BASE_DIR = Path(__file__).resolve().parent.parent
RAW_XLSX_PATH = BASE_DIR / "data" / "raw" / "AU_Bank_Mock_Data.xlsx"
KB_RATES_PATH = BASE_DIR / "data" / "kb_clean" / "rates_and_products.json"

SA_TO_DEBIT_CARD = {
    "BSBDA": "RuPay Classic",
    "Vikaas": "RuPay Classic",
    "Digital": "RuPay Platinum",
    "Value": "Visa Gold",
    "Platinum": "Platinum Debit Card",
    "Royale": "Royale Debit Card",
}

FIRST_NAMES = [
    "Aarav", "Vivaan", "Aditya", "Vihaan", "Arjun", "Sai", "Reyansh", "Ayaan",
    "Krishna", "Ishaan", "Ananya", "Diya", "Saanvi", "Aadhya", "Kiara", "Myra",
    "Pari", "Prisha", "Riya", "Navya", "Rohan", "Karthik", "Nikhil", "Priya",
    "Sneha", "Pooja", "Rahul", "Amit", "Neha", "Vikram",
]
LAST_NAMES = [
    "Sharma", "Verma", "Patel", "Gupta", "Mehta", "Joshi", "Kulkarni", "Nair",
    "Reddy", "Rao", "Singh", "Kumar", "Malhotra", "Kapoor", "Agarwal", "Iyer",
    "Deshmukh", "Bansal", "Chopra", "Bhatia",
]
CREDIT_CARD_TYPES = [
    "AU Altura", "AU Altura Plus", "AU Vetta", "AU Zenith", "AU LIT",
]
TXN_DESCRIPTIONS = [
    ("UPI/SWIGGY/ORDER", "DEBIT", (180, 1250)),
    ("UPI/ZOMATO/PAY", "DEBIT", (150, 980)),
    ("POS/RELIANCE SMART", "DEBIT", (450, 4200)),
    ("ATM/CASH WDL", "DEBIT", (1000, 10000)),
    ("NEFT/SALARY CREDIT", "CREDIT", (35000, 145000)),
    ("UPI/AMAZON PAY", "DEBIT", (300, 5500)),
    ("IMPS/TRANSFER IN", "CREDIT", (2000, 25000)),
    ("ECOM/FLIPKART", "DEBIT", (500, 7500)),
]


def build_rates_and_products() -> dict:
    """Return structured AU Bank rates, products, and advisory rules."""
    return {
        "bank_name": "AU Small Finance Bank",
        "currency": "INR",
        "advisory_thresholds": {
            "idle_savings_min_balance": 100000,
            "fd_maturity_alert_days": 30,
            "emi_due_alert_days": 7,
            "cc_due_alert_days": 7,
        },
        "savings_accounts": {
            "BSBDA": {
                "interest_rate_pct": 3.0,
                "min_amb": 0,
                "debit_card": "RuPay Classic",
            },
            "Vikaas": {
                "interest_rate_pct": 3.5,
                "min_amb": 2000,
                "debit_card": "RuPay Classic",
            },
            "Digital": {
                "interest_rate_pct": 5.0,
                "min_amb": 0,
                "debit_card": "RuPay Platinum",
            },
            "Value": {
                "interest_rate_pct": 5.5,
                "min_amb": 5000,
                "debit_card": "Visa Gold",
            },
            "Platinum": {
                "interest_rate_pct": 6.5,
                "min_amb": 25000,
                "debit_card": "Platinum Debit Card",
            },
            "Royale": {
                "interest_rate_pct": 7.25,
                "min_amb": 100000,
                "debit_card": "Royale Debit Card",
            },
        },
        "fixed_deposits": {
            "min_amount": 1000,
            "best_rate_pct": 8.0,
            "senior_citizen_bonus_pct": 0.5,
            "tenures": [
                {"label": "7 days - 45 days", "rate_pct": 3.75},
                {"label": "6 months - 12 months", "rate_pct": 7.25},
                {"label": "12 months 1 day - 18 months", "rate_pct": 8.0},
                {"label": "18 months 1 day - 36 months", "rate_pct": 7.75},
            ],
            "renewal_options": [
                "Auto-renew principal and interest",
                "Auto-renew principal only (credit interest to savings)",
                "Credit full maturity proceeds to linked savings account",
            ],
        },
        "debit_cards": {
            "RuPay Classic": {"daily_atm_limit": 25000, "daily_pos_ecom_limit": 50000},
            "RuPay Platinum": {"daily_atm_limit": 50000, "daily_pos_ecom_limit": 100000},
            "Visa Gold": {"daily_atm_limit": 50000, "daily_pos_ecom_limit": 150000},
            "Platinum Debit Card": {"daily_atm_limit": 100000, "daily_pos_ecom_limit": 300000},
            "Royale Debit Card": {"daily_atm_limit": 200000, "daily_pos_ecom_limit": 500000},
        },
        "credit_cards": {
            "AU Altura": {"annual_fee": 199, "reward_rate": "1% cashback"},
            "AU Altura Plus": {"annual_fee": 499, "reward_rate": "1.5% cashback"},
            "AU Vetta": {"annual_fee": 2999, "reward_rate": "4X rewards on travel & dining"},
            "AU Zenith": {"annual_fee": 7999, "reward_rate": "5X rewards + lounge access"},
            "AU LIT": {"annual_fee": 0, "reward_rate": "Customizable feature-based"},
        },
        "loans": {
            "Personal Loan": {"interest_rate_pct": "10.75% - 18.00%"},
            "Home Loan": {"interest_rate_pct": "8.75% - 10.50%"},
            "Vehicle Loan": {"interest_rate_pct": "9.25% - 12.00%"},
        },
    }


def generate_mock_data() -> tuple[pd.DataFrame, pd.DataFrame]:
    """Generate 100 synthetic customers and their last 5 transactions."""
    random.seed(42)
    today = date.today()
    customers = []
    transactions = []

    sa_types = list(SA_TO_DEBIT_CARD.keys())

    # 1. Demo Persona: Aarav Sharma (CIF1001)
    aarav_sa1 = "23010010001001"
    aarav_sa2 = "23010010002001"
    customers.append({
        "CIF_ID": "CIF1001",
        "Name": "Aarav Sharma",
        "Mobile_Number": "9876543210",
        "SA1_Number": aarav_sa1,
        "SA1_Type": "Digital",
        "SA1_Balance": 285000.0,
        "SA2_Number": aarav_sa2,
        "SA2_Type": "Value",
        "SA2_Balance": 42500.0,
        "SA3_Number": None,
        "SA3_Type": None,
        "SA3_Balance": None,
        "FD_Balance": 150000.0,
        "FD_Interest_Rate": 7.75,
        "FD_Maturity_Date": (today + timedelta(days=12)).isoformat(),
        "Loan_Balance": 320000.0,
        "EMI_Amount": 12500.0,
        "EMIs_Paid": 14,
        "EMIs_Left": 22,
        "EMI_Due_Date": (today + timedelta(days=4)).isoformat(),
        "Debit_Card_Last4": "4512",
        "Debit_Card_Type": SA_TO_DEBIT_CARD["Digital"],
        "Debit_Card_Status": "ACTIVE",
        "ECOM_Status": "DISABLED",
        "POS_Status": "ENABLED",
        "ATM_Status": "ENABLED",
        "Intl_Status": "DISABLED",
        "Daily_Limit": 100000.0,
        "Account_Status": "ACTIVE",
        "Block_Reason": None,
        "Blocked_Until": None,
        "Self_Unblock_Allowed": True,
        "Credit_Card_Last4": "8834",
        "Credit_Card_Type": "AU Vetta",
        "Credit_Card_Outstanding": 18450.0,
        "Credit_Card_Limit": 150000.0,
        "Credit_Card_Due_Date": (today + timedelta(days=5)).isoformat(),
        "Credit_Card_Bill_Date": (today - timedelta(days=15)).isoformat(),
    })

    aarav_txns = [
        (aarav_sa1, (today - timedelta(days=1)).isoformat(), "ECOM/UNKNOWN MERCH/MUMBAI", "DEBIT", 14500.0),
        (aarav_sa1, (today - timedelta(days=2)).isoformat(), "UPI/SWIGGY/ORDER", "DEBIT", 640.0),
        (aarav_sa1, (today - timedelta(days=4)).isoformat(), "NEFT/SALARY CREDIT", "CREDIT", 115000.0),
        (aarav_sa1, (today - timedelta(days=6)).isoformat(), "POS/RELIANCE SMART", "DEBIT", 2380.0),
        (aarav_sa1, (today - timedelta(days=9)).isoformat(), "ATM/CASH WDL", "DEBIT", 5000.0),
    ]
    for acc, dt, desc, ttype, amt in aarav_txns:
        transactions.append({
            "Account_Number": acc,
            "Date": dt,
            "Description": desc,
            "Type": ttype,
            "Amount": amt,
        })

    # 2. Remaining 99 synthetic customers
    for idx in range(2, 101):
        cif = f"CIF{1000 + idx}"
        name = f"{random.choice(FIRST_NAMES)} {random.choice(LAST_NAMES)}"
        mobile = f"9{random.randint(100000000, 999999999)}"
        num_sa = random.choices([1, 2, 3], weights=[0.5, 0.35, 0.15])[0]

        sa1_type = random.choice(sa_types)
        sa1_num = f"2301001{idx:04d}001"
        sa1_bal = round(random.uniform(5000, 350000), 2)

        sa2_num = f"2301001{idx:04d}002" if num_sa >= 2 else None
        sa2_type = random.choice(sa_types) if num_sa >= 2 else None
        sa2_bal = round(random.uniform(2000, 120000), 2) if num_sa >= 2 else None

        sa3_num = f"2301001{idx:04d}003" if num_sa == 3 else None
        sa3_type = random.choice(sa_types) if num_sa == 3 else None
        sa3_bal = round(random.uniform(1000, 75000), 2) if num_sa == 3 else None

        has_fd = random.random() < 0.55
        fd_bal = round(random.uniform(25000, 500000), 2) if has_fd else 0.0
        fd_rate = random.choice([7.25, 7.5, 7.75, 8.0]) if has_fd else 0.0
        fd_mat = (today + timedelta(days=random.randint(3, 365))).isoformat() if has_fd else None

        has_loan = random.random() < 0.4
        loan_bal = round(random.uniform(50000, 800000), 2) if has_loan else 0.0
        emi_amt = round(loan_bal / random.randint(12, 48), 2) if has_loan else 0.0
        emis_paid = random.randint(1, 24) if has_loan else 0
        emis_left = random.randint(6, 36) if has_loan else 0
        emi_due = (today + timedelta(days=random.randint(1, 28))).isoformat() if has_loan else None

        dc_last4 = f"{random.randint(1000, 9999)}"
        dc_type = SA_TO_DEBIT_CARD[sa1_type]
        dc_status = random.choices(["ACTIVE", "BLOCKED"], weights=[0.92, 0.08])[0]
        ecom_status = random.choices(["ENABLED", "DISABLED"], weights=[0.7, 0.3])[0]
        pos_status = random.choices(["ENABLED", "DISABLED"], weights=[0.85, 0.15])[0]
        atm_status = random.choices(["ENABLED", "DISABLED"], weights=[0.9, 0.1])[0]

        has_cc = random.random() < 0.6
        cc_last4 = f"{random.randint(1000, 9999)}" if has_cc else None
        cc_type = random.choice(CREDIT_CARD_TYPES) if has_cc else None
        cc_limit = float(random.choice([50000, 100000, 150000, 250000])) if has_cc else 0.0
        cc_out = round(random.uniform(0, cc_limit * 0.6), 2) if has_cc else 0.0
        cc_due = (today + timedelta(days=random.randint(1, 25))).isoformat() if has_cc else None
        cc_bill = (today - timedelta(days=random.randint(1, 20))).isoformat() if has_cc else None

        customers.append({
            "CIF_ID": cif,
            "Name": name,
            "Mobile_Number": mobile,
            "SA1_Number": sa1_num,
            "SA1_Type": sa1_type,
            "SA1_Balance": sa1_bal,
            "SA2_Number": sa2_num,
            "SA2_Type": sa2_type,
            "SA2_Balance": sa2_bal,
            "SA3_Number": sa3_num,
            "SA3_Type": sa3_type,
            "SA3_Balance": sa3_bal,
            "FD_Balance": fd_bal,
            "FD_Interest_Rate": fd_rate,
            "FD_Maturity_Date": fd_mat,
            "Loan_Balance": loan_bal,
            "EMI_Amount": emi_amt,
            "EMIs_Paid": emis_paid,
            "EMIs_Left": emis_left,
            "EMI_Due_Date": emi_due,
            "Debit_Card_Last4": dc_last4,
            "Debit_Card_Type": dc_type,
            "Debit_Card_Status": dc_status,
            "ECOM_Status": ecom_status,
            "POS_Status": pos_status,
            "ATM_Status": atm_status,
            "Intl_Status": "DISABLED",
            "Daily_Limit": 100000.0,
            "Account_Status": "ACTIVE",
            "Block_Reason": None,
            "Blocked_Until": None,
            "Self_Unblock_Allowed": True,
            "Credit_Card_Last4": cc_last4,
            "Credit_Card_Type": cc_type,
            "Credit_Card_Outstanding": cc_out,
            "Credit_Card_Limit": cc_limit,
            "Credit_Card_Due_Date": cc_due,
            "Credit_Card_Bill_Date": cc_bill,
        })

        for t_idx in range(5):
            desc, ttype, (low, high) = random.choice(TXN_DESCRIPTIONS)
            transactions.append({
                "Account_Number": sa1_num,
                "Date": (today - timedelta(days=t_idx * 2 + 1)).isoformat(),
                "Description": desc,
                "Type": ttype,
                "Amount": round(random.uniform(low, high), 2),
            })

    return pd.DataFrame(customers), pd.DataFrame(transactions)


def main() -> None:
    """Generate Excel mock data and JSON rates knowledge base."""
    RAW_XLSX_PATH.parent.mkdir(parents=True, exist_ok=True)
    KB_RATES_PATH.parent.mkdir(parents=True, exist_ok=True)

    df_customers, df_txns = generate_mock_data()
    with pd.ExcelWriter(RAW_XLSX_PATH, engine="openpyxl") as writer:
        df_customers.to_excel(writer, sheet_name="Customer_Master", index=False)
        df_txns.to_excel(writer, sheet_name="Last_5_Transactions", index=False)

    rates = build_rates_and_products()
    KB_RATES_PATH.write_text(json.dumps(rates, indent=2), encoding="utf-8")

    if DB_PATH.exists():
        with get_db_connection(DB_PATH) as conn:
            ensure_runtime_tables(conn)
            seed_core_banking_from_customer_master(conn, force_reset=False)

    print(f"Generated {RAW_XLSX_PATH} ({len(df_customers)} customers, {len(df_txns)} transactions)")
    print(f"Generated {KB_RATES_PATH}")


if __name__ == "__main__":
    main()
