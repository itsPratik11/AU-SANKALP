"""Ingest official AU Bank Knowledge Base (.docx and .pdf) into data/kb_clean/."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import docx
from docx.table import Table
from docx.text.paragraph import Paragraph
import pdfplumber

BASE_DIR = Path(__file__).resolve().parent.parent
RAW_KB_DIR = BASE_DIR / "data" / "raw" / "Knowledge Base"
CLEAN_KB_DIR = BASE_DIR / "data" / "kb_clean"


def _slugify(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")


def _format_table_rows(rows: list[list[str]]) -> list[str]:
    """Convert a 2D table into readable, searchable row strings with header context."""
    cleaned_rows = []
    for row in rows:
        cells = [re.sub(r"\s+", " ", (c or "")).strip() for c in row]
        if any(cells):
            cleaned_rows.append(cells)
    if not cleaned_rows:
        return []
    headers = cleaned_rows[0]
    lines: list[str] = [" | ".join(headers)]
    for row in cleaned_rows[1:]:
        paired = []
        for idx, val in enumerate(row):
            if not val:
                continue
            hdr = headers[idx] if idx < len(headers) and headers[idx] else f"Col{idx + 1}"
            paired.append(f"{hdr}: {val}")
        lines.append(" | ".join(paired) if paired else " | ".join(row))
    return lines


def _infer_product_name(title: str, content: str, source_file: str, active_product: str = "") -> str:
    """Infer canonical product_name metadata from section title, parent product, and chunk text."""
    combined = f"{title}\n{content[:500]}".lower()
    if "rates-at-a-glance" in source_file.lower():
        if "savings bank" in combined and ("ivy" in combined or "royale" in combined or "vikaas" in combined):
            return "AU Savings Accounts & Slabs"
        if "term deposit" in combined or "fixed deposit" in combined or "retail fixed deposit" in combined:
            return "Fixed Deposit / Term Deposits"
        if "nre and nro" in combined or "fcnr" in combined:
            return "NRI / NRE / NRO / FCNR Deposits"
        if "debit card" in combined:
            return "AU Debit Cards"
        if "credit card" in combined:
            return "AU Credit Cards"
    if "royale cs" in combined or "company secretar" in combined:
        return "AU Royale CS Savings Account"
    if "royale" in combined and "business" in combined:
        return "AU Royale Business"
    if "royale" in combined:
        return "AU Royale Savings Account"
    if "vikaas" in combined:
        return "AU Vikaas Savings Account"
    if "women" in combined:
        return "AU Women Savings Account"
    if "senior citizen" in combined:
        return "Senior Citizen Savings Account"
    if "bsbda" in combined or "basic savings" in combined:
        return "AU BSBDA Savings Account"
    if "digital savings" in combined:
        return "AU Digital Savings Account"
    if "platinum" in combined:
        return "AU Platinum Savings Account"
    if "ivy" in combined:
        return "AU Ivy Savings Account"
    if "eternity" in combined:
        return "AU Eternity Savings Account"
    if "term deposit" in combined or "fixed deposit" in combined or "retail fixed deposit" in combined:
        return "Fixed Deposit / Term Deposits"
    if "mutual fund" in combined or "arn-" in combined or "amfi" in combined:
        return "Mutual Funds"
    if "irdai" in combined or "health insurance" in combined or "life insurance" in combined:
        return "Insurance (Life & Health)"
    if "3-in-1" in combined or "3in1" in combined:
        return "AU 3-in-1 Account"
    if "personal loan" in combined:
        return "Personal Loan"
    if "credit card" in combined:
        return "AU Credit Cards"
    if "debit card" in combined:
        return "AU Debit Cards"
    return active_product or title or source_file


def _infer_doc_type(source_file: str, title: str, content: str) -> str:
    """Classify chunk into rate_sheet, fee_schedule, or product_kb."""
    low = f"{source_file} {title} {content[:300]}".lower()
    if "rates-at-a-glance" in source_file.lower():
        if any(k in low for k in ("charge", "fee", "locker", "draft", "cheque", "neft", "rtgs", "imps")):
            return "fee_schedule"
        return "rate_sheet"
    if any(k in low for k in ("schedule of charges", "processing fee", "annual fee", "locker charges")):
        return "fee_schedule"
    return "product_kb"


def _make_chunk(
    source_file: str,
    title: str,
    chunk_type: str,
    content: str,
    active_product: str = "",
) -> dict[str, Any]:
    return {
        "source_file": source_file,
        "title": title,
        "type": chunk_type,
        "product_name": _infer_product_name(title, content, source_file, active_product=active_product),
        "doc_type": _infer_doc_type(source_file, title, content),
        "is_discontinued": "discontinued" in f"{title}\n{content}".lower(),
        "content": content,
    }


def _detect_top_product(heading: str) -> str | None:
    """Detect top-level product heading so subsections inherit accurate product_name."""
    raw = heading.strip()
    low = raw.lower()
    if len(raw) > 65 or raw.endswith((":", ".", "?")) or any(
        skip in low for skip in ("benefit", "feature", "alternative", "comparison", "overview", "requirement", "calculator", "program:")
    ):
        return None
    is_top_prefix = bool(
        re.match(
            r"^(?:\d+\.\s+)?(?:au\s+|senior\s+citizen\s+savings|fixed\s+deposit|term\s+deposit|recurring\s+deposit|mutual\s+fund|health\s+insurance|life\s+insurance|3-in-1|personal\s+loan|home\s+loan|gold\s+loan|car\s+loan|vehicle\s+loan)",
            low,
        )
    )
    if not is_top_prefix:
        return None
    if "royale cs" in low or "company secretar" in low:
        return "AU Royale CS Savings Account"
    if "royale" in low and "business" in low:
        return "AU Royale Business"
    if "royale" in low and ("savings" in low or "program" in low):
        return "AU Royale Savings Account"
    if "vikaas" in low:
        return "AU Vikaas Savings Account"
    if "women" in low and "savings" in low:
        return "AU Women Savings Account"
    if "senior citizen" in low and ("savings" in low or "account" in low):
        return "Senior Citizen Savings Account"
    if "bsbda" in low or "basic savings" in low:
        return "AU BSBDA Savings Account"
    if "digital savings" in low:
        return "AU Digital Savings Account"
    if "platinum" in low and ("savings" in low or "account" in low):
        return "AU Platinum Savings Account"
    if "ivy" in low:
        return "AU Ivy Savings Account"
    if "eternity" in low:
        return "AU Eternity Savings Account"
    if "fixed deposit" in low or "term deposit" in low or "recurring deposit" in low:
        return "Fixed Deposit / Term Deposits"
    if "mutual fund" in low:
        return "Mutual Funds"
    if "health insurance" in low or "life insurance" in low:
        return "Insurance (Life & Health)"
    if "3-in-1" in low or "3in1" in low:
        return "AU 3-in-1 Account"
    if "personal loan" in low:
        return "Personal Loan"
    if "home loan" in low:
        return "Home Loan"
    if "gold loan" in low:
        return "Gold Loan"
    if "car loan" in low or "vehicle loan" in low:
        return "Vehicle / Car Loan"
    return None


def parse_docx(path: Path) -> dict[str, Any]:
    """Extract deduplicated paragraphs, intact tables, and metadata-tagged chunks from a .docx KB file."""
    doc = docx.Document(path)
    paragraphs = [p.text.strip() for p in doc.paragraphs if p.text.strip()]
    tables: list[list[list[str]]] = []
    chunks: list[dict[str, Any]] = []
    seen_contents: set[str] = set()

    current_section = path.stem
    active_product = ""
    section_buffer: list[str] = []

    def _add_unique_chunk(title: str, chunk_type: str, content: str) -> None:
        norm_key = re.sub(r"\s+", " ", content.strip().lower())
        if not norm_key or norm_key in seen_contents:
            return
        seen_contents.add(norm_key)
        chunks.append(_make_chunk(path.name, title, chunk_type, content, active_product=active_product))

    def _flush_section() -> None:
        if section_buffer:
            content = "\n".join(section_buffer).strip()
            section_buffer.clear()
            # Skip bare single-line heading-only buffers with no body details
            if "\n" not in content and len(content) < 90 and content.lower() == current_section.lower():
                return
            _add_unique_chunk(current_section, "section", content)

    # Iterate body elements in document order using python-docx wrappers (avoids XML itertext duplication)
    for child in doc.element.body.iterchildren():
        tag = child.tag.split("}")[-1]
        if tag == "p":
            para = Paragraph(child, doc)
            text = para.text.strip()
            if not text:
                continue
            style_name = (para.style.name if para.style else "") or ""
            is_bold_heading = (
                len(text) <= 90
                and bool(para.runs)
                and all(r.bold for r in para.runs if r.text.strip())
            )
            is_product_heading = bool(
                re.match(r"^(?:\d+\.\s+)?AU\s+[A-Z]", text)
                or re.match(r"^(?:Mutual Funds|Health Insurance|Life Insurance|3-in-1|Fixed Deposit|Recurring Deposit)", text)
            )
            if "Heading" in style_name or is_bold_heading or is_product_heading or (len(text) <= 80 and text.isupper()):
                _flush_section()
                top_prod = _detect_top_product(text)
                if top_prod:
                    active_product = top_prod
                current_section = text
            section_buffer.append(text)
            if len("\n".join(section_buffer)) >= 1200:
                _flush_section()
        elif tag == "tbl":
            _flush_section()
            tbl = Table(child, doc)
            rows = [[cell.text.strip().replace("\n", " ") for cell in row.cells] for row in tbl.rows]
            rows = [r for r in rows if any(r)]
            if rows:
                tables.append(rows)
                formatted_lines = _format_table_rows(rows)
                chunk_text = f"{current_section} [Table]\n" + "\n".join(formatted_lines)
                _add_unique_chunk(current_section, "table", chunk_text)

    _flush_section()

    table_text_parts = ["\n".join(_format_table_rows(t)) for t in tables]
    combined_text = "\n".join(paragraphs + table_text_parts)

    return {
        "source_file": path.name,
        "paragraphs": paragraphs,
        "tables": tables,
        "chunks": chunks,
        "text": combined_text,
    }


def parse_pdf(path: Path) -> dict[str, Any]:
    """Extract intact per-page text, full rate/fee tables, and metadata-tagged chunks from a .pdf KB file."""
    pages = []
    chunks: list[dict[str, Any]] = []
    full_text_parts = []
    with pdfplumber.open(path) as pdf:
        for idx, page in enumerate(pdf.pages, start=1):
            text = (page.extract_text() or "").strip()
            tables = page.extract_tables() or []
            pages.append({"page": idx, "text": text, "tables": tables})
            if text:
                full_text_parts.append(f"[Page {idx}]\n{text}")
                chunks.append(_make_chunk(path.name, f"{path.stem} Page {idx}", "page_text", f"[Page {idx}]\n{text}"))
            for t_idx, tbl in enumerate(tables, start=1):
                formatted = _format_table_rows([[c or "" for c in row] for row in tbl])
                if formatted:
                    table_text = f"[Page {idx} Table {t_idx}]\n" + "\n".join(formatted)
                    chunks.append(_make_chunk(path.name, f"{path.stem} Page {idx} Table {t_idx}", "table", table_text))
                    full_text_parts.append(table_text)
    return {
        "source_file": path.name,
        "page_count": len(pages),
        "pages": pages,
        "chunks": chunks,
        "text": "\n\n".join(full_text_parts),
    }


def sync_knowledge_base() -> dict[str, Any]:
    """Parse all files in data/raw/Knowledge Base/ into data/kb_clean/."""
    CLEAN_KB_DIR.mkdir(parents=True, exist_ok=True)

    # Remove old mock rates_and_products.json if present
    old_mock = CLEAN_KB_DIR / "rates_and_products.json"
    if old_mock.exists():
        old_mock.unlink()

    sources: list[dict[str, str]] = []
    parsed_docs: dict[str, Any] = {}

    for path in sorted(RAW_KB_DIR.iterdir()):
        if path.suffix.lower() == ".docx":
            data = parse_docx(path)
            out_name = f"{_slugify(path.stem)}.json"
        elif path.suffix.lower() == ".pdf":
            data = parse_pdf(path)
            out_name = f"{_slugify(path.stem)}.json"
        else:
            continue

        out_path = CLEAN_KB_DIR / out_name
        out_path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
        sources.append({"source_file": path.name, "clean_file": out_name})
        parsed_docs[out_name] = data
        print(f"Synced {path.name} -> {out_path.name}")

    # Extract official FD peak rate from rates-at-a-glance PDF text
    pdf_text = ""
    for name, doc in parsed_docs.items():
        if "rates_at_a_glance" in name:
            pdf_text = doc.get("text", "")
            break

    fd_rates = [float(m) for m in re.findall(r"(\d+\.\d{2})%", pdf_text)]
    best_fd_regular = max([r for r in fd_rates if 6.0 <= r <= 7.5], default=7.25)
    best_fd_senior = max([r for r in fd_rates if 7.5 <= r <= 8.5], default=7.75)

    index_data = {
        "effective_date": "23rd April 2026",
        "sources": sources,
        "advisory_thresholds": {
            "idle_savings_min_balance": 100000,
            "fd_maturity_alert_days": 30,
            "emi_due_alert_days": 7,
            "cc_due_alert_days": 7,
        },
        "official_highlights": {
            "best_fd_regular_pct": best_fd_regular,
            "best_fd_senior_pct": best_fd_senior,
            "fd_renewal_options": [
                "Auto-renew principal and interest",
                "Auto-renew principal only (credit interest to linked savings account)",
                "Credit full maturity proceeds to linked savings account",
            ],
        },
    }
    index_path = CLEAN_KB_DIR / "kb_index.json"
    index_path.write_text(json.dumps(index_data, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"Generated {index_path.name} with {len(sources)} official KB files")
    return index_data


if __name__ == "__main__":
    sync_knowledge_base()
