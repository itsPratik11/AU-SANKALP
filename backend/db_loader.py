"""Load official AU Bank Excel data into SQLite and initialize audit log table."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pandas as pd

from backend.database import (
    DB_PATH,
    ensure_runtime_tables,
    get_db_connection,
    seed_core_banking_from_customer_master,
)

BASE_DIR = Path(__file__).resolve().parent.parent
RAW_XLSX_PATH = BASE_DIR / "data" / "raw" / "Inbound_Voice_Agent_Dummy_Data.xlsx"

STRING_COLS_CUSTOMERS = {
    "CIF ID": str,
    "Mobile No": str,
    "Savings Acct 1": str,
    "Savings Acct 2": str,
    "Savings Acct 3": str,
    "Debit Card Last4": str,
    "Credit Card Last4": str,
}

STRING_COLS_TXNS = {
    "Account No": str,
}


TRIAL_ACCOUNT_NO = "100099994521"
TRIAL_SALARY_ACCOUNT_NO = "100099994512"
TRIAL_CUSTOMER = {
    "Customer Name": "Pratik Kumawat",
    "Mobile No": "9876543210",
    "CIF ID": "CIF9999",
    "DOB": "1996-05-14",
    "Email": "pratik.kumawat@example.com",
    "Savings Acct 1": TRIAL_ACCOUNT_NO,
    "Savings Acct 1 Type": "AU Royale Savings Account",
    "Balance 1": 148500.0,
    "Savings Acct 2": TRIAL_SALARY_ACCOUNT_NO,
    "Savings Acct 2 Type": "AU Salary Account",
    "Balance 2": 62000.0,
    "Savings Acct 3": None,
    "Savings Acct 3 Type": None,
    "Balance 3": None,
    "FD Balance": 250000.0,
    "FD Interest Rate": "7.25%",
    "FD Maturity Date": "2027-01-10",
    "Loan Balance": 320000.0,
    "EMI Amount": 11500.0,
    "EMIs Paid": 14,
    "EMIs Left": 22,
    "Emi Due Date": "2026-12-20",
    "Debit Card Last4": "9999",
    "ECOM": "DISABLED",
    "POS": "ENABLED",
    "ATM": "ENABLED",
    "Credit Card Last4": "6712",
    "Credit Card Type": "AU Zenith Credit Card",
    "CC Outstanding": 18450.0,
    "CC Limit": 200000.0,
    "CC Due Date": "2026-12-22",
    "CC Bill Date": "2026-12-05",
    "Debit Card Status": "ACTIVE",
}

TRIAL_TRANSACTIONS = [
    {"Account No": TRIAL_ACCOUNT_NO, "Txn Date": "2026-12-14", "Txn Description": "UPI/Swiggy Instamart", "Txn Type": "DEBIT", "Amount": 645.0},
    {"Account No": TRIAL_ACCOUNT_NO, "Txn Date": "2026-12-14", "Txn Description": "UPI/Bistro Restaurant", "Txn Type": "DEBIT", "Amount": 1250.0},
    {"Account No": TRIAL_ACCOUNT_NO, "Txn Date": "2026-12-10", "Txn Description": "NEFT/HDFC Rent Transfer", "Txn Type": "DEBIT", "Amount": 18500.0},
    {"Account No": TRIAL_ACCOUNT_NO, "Txn Date": "2026-12-07", "Txn Description": "POS/Reliance Digital Jaipur", "Txn Type": "DEBIT", "Amount": 3299.0},
    {"Account No": TRIAL_ACCOUNT_NO, "Txn Date": "2026-12-03", "Txn Description": "UPI/Amazon Pay India", "Txn Type": "DEBIT", "Amount": 1490.0},
    {"Account No": TRIAL_SALARY_ACCOUNT_NO, "Txn Date": "2026-12-12", "Txn Description": "IMPS/Salary Credit", "Txn Type": "CREDIT", "Amount": 85000.0},
    {"Account No": TRIAL_SALARY_ACCOUNT_NO, "Txn Date": "2026-12-14", "Txn Description": "UPI/Urban Mart", "Txn Type": "DEBIT", "Amount": 2000.0},
]


def _upsert_trial_customer(conn: sqlite3.Connection) -> None:
    """Ensure the guaranteed trial customer (Pratik Kumawat / CIF9999 / 9876543210) exists."""
    cols = [r[1] for r in conn.execute("PRAGMA table_info(customer_master)").fetchall()]
    conn.execute('DELETE FROM customer_master WHERE "CIF ID" = ? OR "Mobile No" = ?', ("CIF9999", "9876543210"))
    values = [TRIAL_CUSTOMER.get(c) for c in cols]
    placeholders = ", ".join("?" for _ in cols)
    col_names = ", ".join(f'"{c}"' for c in cols)
    conn.execute(f"INSERT INTO customer_master ({col_names}) VALUES ({placeholders})", values)

    conn.execute('DELETE FROM last_5_transactions WHERE "Account No" IN (?, ?)', (TRIAL_ACCOUNT_NO, TRIAL_SALARY_ACCOUNT_NO))
    for txn in TRIAL_TRANSACTIONS:
        conn.execute(
            'INSERT INTO last_5_transactions ("Account No", "Txn Date", "Txn Description", "Txn Type", "Amount") VALUES (?, ?, ?, ?, ?)',
            (txn["Account No"], txn["Txn Date"], txn["Txn Description"], txn["Txn Type"], txn["Amount"]),
        )

    for acct_type, card_name in [
        ("AU Royale Savings Account", "AU Royale Debit Card"),
        ("AU Salary Account", "AU Platinum Debit Card"),
    ]:
        existing_map = conn.execute(
            'SELECT 1 FROM acct_debit_card_mapping WHERE "Account Type" = ?',
            (acct_type,),
        ).fetchone()
        if not existing_map:
            conn.execute(
                'INSERT INTO acct_debit_card_mapping ("Account Type", "Debit Card") VALUES (?, ?)',
                (acct_type, card_name),
            )


def load_database() -> None:
    """Load official Excel sheets into SQLite and initialize encrypted runtime tables."""
    if not RAW_XLSX_PATH.exists():
        raise FileNotFoundError(f"Official Excel file not found: {RAW_XLSX_PATH}")

    df_customers = pd.read_excel(
        RAW_XLSX_PATH, sheet_name="Customer_Master", dtype=STRING_COLS_CUSTOMERS
    )
    if "Debit Card Status" not in df_customers.columns:
        df_customers["Debit Card Status"] = "ACTIVE"
    if "DOB" not in df_customers.columns:
        df_customers["DOB"] = "1990-01-01"
    if "Email" not in df_customers.columns:
        df_customers["Email"] = df_customers["CIF ID"].astype(str).str.lower() + "@example.com"

    df_txns = pd.read_excel(
        RAW_XLSX_PATH, sheet_name="Last_5_Transactions", dtype=STRING_COLS_TXNS
    )
    df_mapping = pd.read_excel(
        RAW_XLSX_PATH, sheet_name="Acct Debit card Mapping", dtype=str
    )

    with get_db_connection(DB_PATH) as conn:
        df_customers.to_sql("customer_master", conn, if_exists="replace", index=False)
        df_txns.to_sql("last_5_transactions", conn, if_exists="replace", index=False)
        df_mapping.to_sql("acct_debit_card_mapping", conn, if_exists="replace", index=False)
        _upsert_trial_customer(conn)
        ensure_runtime_tables(conn)
        seed_core_banking_from_customer_master(conn, force_reset=True)

        cust_count = conn.execute("SELECT COUNT(*) FROM customer_master").fetchone()[0]
        txn_count = conn.execute("SELECT COUNT(*) FROM last_5_transactions").fetchone()[0]
        map_count = conn.execute("SELECT COUNT(*) FROM acct_debit_card_mapping").fetchone()[0]

    print(
        f"Loaded {cust_count} customers, {txn_count} transactions, {map_count} card mappings into {DB_PATH}"
    )


if __name__ == "__main__":
    load_database()
