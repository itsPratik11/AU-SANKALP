"""Fast local Hybrid RAG Retriever (BM25 + Semantic Cosine + Reciprocal Rank Fusion)."""

from __future__ import annotations

import json
import math
import re
import time
from pathlib import Path
from typing import Any

import numpy as np
from rank_bm25 import BM25Okapi

BASE_DIR = Path(__file__).resolve().parent.parent
CLEAN_KB_DIR = BASE_DIR / "data" / "kb_clean"
KB_INDEX_PATH = CLEAN_KB_DIR / "kb_index.json"

TOPIC_FILES = {
    "rates": {"rates_at_a_glance_23rdapr_2026_copy.json"},
    "casa_td": {"casa_td_kb.json"},
    "assets_loans": {"assets_kb.json"},
    "mf_insurance": {"mf_hi_li_3in1_kb.json"},
}

CROSS_LINGUAL_MAP: dict[str, list[str]] = {
    "fd": ["fixed", "deposit", "term", "deposit", "td"],
    "td": ["term", "deposit", "fixed", "deposit"],
    "sb": ["savings", "account"],
    "cc": ["credit", "card"],
    "dc": ["debit", "card"],
    "mf": ["mutual", "fund"],
    "hi": ["health", "insurance"],
    "li": ["life", "insurance"],
    "3in1": ["3-in-1", "demat", "trading", "mutual", "fund", "insurance"],
    "bsbda": ["bsbda", "zero", "balance", "nil", "savings"],
    "ब्याज": ["interest", "rate", "rates", "slab"],
    "byaj": ["interest", "rate", "rates", "slab"],
    "बचत": ["savings", "account"],
    "bachat": ["savings", "account"],
    "खाता": ["account", "savings"],
    "khata": ["account", "savings"],
    "ऋण": ["loan", "personal", "home", "car", "gold"],
    "लोन": ["loan", "personal", "home", "car", "gold"],
    "कार": ["car", "auto", "loan"],
    "बीमा": ["insurance", "life", "health"],
    "bima": ["insurance", "life", "health"],
    "लॉकर": ["locker", "charges"],
    "वरिष्ठ": ["senior", "citizen", "fd"],
    "न्यूनतम": ["minimum", "balance", "amb", "nil"],
    "शुल्क": ["fee", "fees", "charges", "processing"],
    "चार्ज": ["fee", "fees", "charges"],
    "दस्तावेज": ["documents", "required", "kyc"],
    "पात्रता": ["eligibility", "criteria"],
    "लॉन्ज": ["lounge", "airport", "card"],
    "सैलरी": ["salary", "account"],
    "सुरक्षित": ["fixed", "deposit", "safe"],
    "एफडी": ["fixed", "deposit", "fd"],
    "म्यूचुअल": ["mutual", "fund"],
    "फंड": ["fund", "mutual"],
    "ऑनलाइन": ["online", "shopping", "credit", "card", "ecom"],
    "विदेश": ["forex", "international", "card", "nre", "nro", "fcnr"],
}


def _tokenize_with_expansion(text: str) -> list[str]:
    """Tokenize English/Devanagari/Hinglish text and expand cross-lingual banking synonyms."""
    low = text.lower()
    raw_tokens = re.findall(r"[a-zA-Z0-9\u0900-\u097F]+(?:\.[0-9]+)?", low)
    expanded: list[str] = []
    for tok in raw_tokens:
        if len(tok) <= 1 and not tok.isdigit():
            continue
        expanded.append(tok)
        for syn in CROSS_LINGUAL_MAP.get(tok, []):
            expanded.append(syn)
    # Systemic banking unit & term expansions
    if re.search(r"\b1\s*(?:year|yr)\b", low):
        expanded.extend(["12", "months", "tenure"])
    if re.search(r"\b3\s*(?:years|yrs|year)\b", low):
        expanded.extend(["36", "months", "tenure"])
    if "minimum balance" in low or "amb" in low or "aqb" in low:
        expanded.extend(["amb", "aqb", "minimum", "balance"])
    if "savings" in low:
        expanded.extend(["slab", "slabs", "deposit", "accounts"])
    if "mutual fund" in low or "mutual funds" in low:
        expanded.extend(["amfi", "arn", "distributor"])
    return expanded


def _char_ngrams(text: str, n: int = 3) -> list[str]:
    cleaned = re.sub(r"\s+", " ", text.lower()).strip()
    if len(cleaned) < n:
        return [cleaned] if cleaned else []
    return [cleaned[i : i + n] for i in range(len(cleaned) - n + 1)]


class HybridKBRetriever:
    """In-memory BM25 + TF-IDF Cosine + Reciprocal Rank Fusion retriever over data/kb_clean/."""

    def __init__(self, kb_dir: Path = CLEAN_KB_DIR) -> None:
        self.kb_dir = kb_dir
        self.chunks: list[dict[str, Any]] = []
        self.bm25: BM25Okapi | None = None
        self.vocab: dict[str, int] = {}
        self.idf: np.ndarray | None = None
        self.tfidf_matrix: np.ndarray | None = None
        self._load_index()

    def _load_index(self) -> None:
        self.chunks = []
        if not self.kb_dir.exists():
            return

        for path in sorted(self.kb_dir.glob("*.json")):
            if path.name in {"kb_index.json", "fd_rates_structured.json"}:
                continue
            doc = json.loads(path.read_text(encoding="utf-8"))
            source_file = doc.get("source_file", path.name)
            doc_chunks = doc.get("chunks") or []
            if doc_chunks:
                for ch in doc_chunks:
                    content = ch.get("content", "").strip()
                    title = ch.get("title", source_file).strip()
                    if content:
                        self.chunks.append({
                            "clean_file": path.name,
                            "source_file": source_file,
                            "title": title,
                            "type": ch.get("type", "section"),
                            "product_name": ch.get("product_name", title),
                            "doc_type": ch.get("doc_type", "product_kb"),
                            "is_discontinued": bool(ch.get("is_discontinued", False)),
                            "content": content,
                            "search_text": f"{source_file} {title} {ch.get('product_name', '')}\n{content}",
                        })
            else:
                text = doc.get("text", "")
                lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
                for i in range(0, len(lines), 12):
                    batch = "\n".join(lines[i : i + 12])
                    if batch:
                        self.chunks.append({
                            "clean_file": path.name,
                            "source_file": source_file,
                            "title": source_file,
                            "type": "text",
                            "content": batch,
                            "search_text": f"{source_file}\n{batch}",
                        })

        if not self.chunks:
            return

        tokenized_docs = [_tokenize_with_expansion(c["search_text"]) for c in self.chunks]
        self.bm25 = BM25Okapi(tokenized_docs)

        # Build lightweight semantic vector space (expanded words + char 3-grams)
        doc_features: list[dict[str, int]] = []
        df_counts: dict[str, int] = {}
        for idx, c in enumerate(self.chunks):
            feats: dict[str, int] = {}
            words = tokenized_docs[idx]
            for w in words:
                feats[w] = feats.get(w, 0) + 1
            for bg in zip(words, words[1:]):
                key = f"{bg[0]}_{bg[1]}"
                feats[key] = feats.get(key, 0) + 1
            for cg in _char_ngrams(" ".join(words[:80]), 3):
                ckey = f"c:{cg}"
                feats[ckey] = feats.get(ckey, 0) + 1
            doc_features.append(feats)
            for k in feats:
                df_counts[k] = df_counts.get(k, 0) + 1

        # Keep terms appearing across <= 85% of chunks to stay compact and fast
        n_docs = len(self.chunks)
        max_df = max(2, int(n_docs * 0.85))
        kept_terms = [t for t, df in df_counts.items() if df <= max_df]
        self.vocab = {t: i for i, t in enumerate(kept_terms)}
        self.idf = np.array(
            [math.log((n_docs + 1.0) / (df_counts[t] + 1.0)) + 1.0 for t in kept_terms],
            dtype=np.float32,
        )
        mat = np.zeros((n_docs, len(kept_terms)), dtype=np.float32)
        for row_idx, feats in enumerate(doc_features):
            for term, tf in feats.items():
                col_idx = self.vocab.get(term)
                if col_idx is not None:
                    mat[row_idx, col_idx] = (1.0 + math.log(tf)) * self.idf[col_idx]
        norms = np.linalg.norm(mat, axis=1, keepdims=True)
        norms[norms == 0] = 1.0
        self.tfidf_matrix = mat / norms

    def search(self, query: str, topic: str = "all", top_k: int = 4) -> dict[str, Any]:
        """Retrieve top_k chunks using BM25 + semantic cosine + Reciprocal Rank Fusion."""
        t0 = time.perf_counter()
        if not self.chunks or self.bm25 is None or self.tfidf_matrix is None or self.idf is None:
            return {"citations": [], "results": [], "latency_ms": 0.0, "retrieval_mode": "empty"}

        q_tokens = _tokenize_with_expansion(query)
        if not q_tokens:
            q_tokens = [query.lower().strip()]

        bm25_scores = np.array(self.bm25.get_scores(q_tokens), dtype=np.float32)

        q_vec = np.zeros(len(self.vocab), dtype=np.float32)
        q_feats: dict[str, int] = {}
        for w in q_tokens:
            q_feats[w] = q_feats.get(w, 0) + 1
        for bg in zip(q_tokens, q_tokens[1:]):
            key = f"{bg[0]}_{bg[1]}"
            q_feats[key] = q_feats.get(key, 0) + 1
        for cg in _char_ngrams(" ".join(q_tokens), 3):
            ckey = f"c:{cg}"
            q_feats[ckey] = q_feats.get(ckey, 0) + 1
        for term, tf in q_feats.items():
            col_idx = self.vocab.get(term)
            if col_idx is not None:
                q_vec[col_idx] = (1.0 + math.log(tf)) * self.idf[col_idx]
        q_norm = float(np.linalg.norm(q_vec))
        if q_norm > 0:
            q_vec /= q_norm
        sem_scores = self.tfidf_matrix @ q_vec

        allowed_files = TOPIC_FILES.get(topic)
        candidate_indices = [
            i for i, ch in enumerate(self.chunks)
            if allowed_files is None or ch["clean_file"] in allowed_files
        ]
        if not candidate_indices:
            candidate_indices = list(range(len(self.chunks)))

        bm25_ranked = sorted(candidate_indices, key=lambda i: float(bm25_scores[i]), reverse=True)
        sem_ranked = sorted(candidate_indices, key=lambda i: float(sem_scores[i]), reverse=True)

        rrf_k = 60.0
        rrf_scores: dict[int, float] = {}
        for rank, idx in enumerate(bm25_ranked[:40], start=1):
            if bm25_scores[idx] > 0:
                rrf_scores[idx] = rrf_scores.get(idx, 0.0) + 1.0 / (rrf_k + rank)
        for rank, idx in enumerate(sem_ranked[:40], start=1):
            if sem_scores[idx] > 0:
                rrf_scores[idx] = rrf_scores.get(idx, 0.0) + 1.0 / (rrf_k + rank)
        # Ensure matching rate_sheet / fee_schedule chunks are never starved by raw [:40] cutoff
        for idx in candidate_indices:
            if idx not in rrf_scores and self.chunks[idx].get("doc_type") in {"rate_sheet", "fee_schedule"}:
                if bm25_scores[idx] > 0 or sem_scores[idx] > 0:
                    rrf_scores[idx] = 0.005

        # Rate-Sheet Priority & Cross-Product Bleed Guard
        q_low = query.lower()
        is_rate_or_fee_query = any(
            kw in q_low
            for kw in (
                "rate", "rates", "slab", "interest", "amb", "aqb", "minimum balance",
                "fee", "fees", "charges", "tenure", "fd", "fixed deposit",
                "ब्याज", "दर", "न्यूनतम", "शुल्क", "વ્યાજ", "व्याज",
            )
        )
        specific_variants = [
            ("royale cs", "AU Royale CS Savings Account"),
            ("company secretar", "AU Royale CS Savings Account"),
            ("royale", "AU Royale Savings Account"),
            ("vikaas", "AU Vikaas Savings Account"),
            ("women", "AU Women Savings Account"),
            ("senior citizen", "Senior Citizen Savings Account"),
            ("bsbda", "AU BSBDA Savings Account"),
            ("digital savings", "AU Digital Savings Account"),
            ("platinum", "AU Platinum Savings Account"),
            ("ivy", "AU Ivy Savings Account"),
            ("eternity", "AU Eternity Savings Account"),
        ]
        requested_variant: str | None = None
        for kw, prod in specific_variants:
            if kw in q_low:
                requested_variant = prod
                break

        is_nri_query = any(k in q_low for k in ("nre", "nro", "nri", "fcnr", "non resident", "non-resident"))
        is_loan_query = any(k in q_low for k in ("loan", "emi", "processing fee", "home loan", "car loan", "gold loan", "personal loan"))
        is_fd_query = any(k in q_low for k in ("fd", "fixed deposit", "term deposit", "tenure", "एफडी"))
        is_savings_or_amb_query = any(k in q_low for k in ("savings", "slab", "amb", "aqb", "minimum balance"))
        is_mf_query = "mutual fund" in q_low or "amfi" in q_low or "arn" in q_low

        for idx in list(rrf_scores.keys()):
            ch = self.chunks[idx]
            prod = ch.get("product_name", "")
            doc_type = ch.get("doc_type", "product_kb")
            src = ch.get("source_file", "")

            if is_rate_or_fee_query:
                if doc_type == "rate_sheet":
                    rrf_scores[idx] += 0.025
                    if ch.get("type") == "table":
                        rrf_scores[idx] += 0.008
                elif doc_type == "fee_schedule":
                    rrf_scores[idx] += 0.010

            if is_savings_or_amb_query and prod == "AU Savings Accounts & Slabs":
                rrf_scores[idx] += 0.020
            if is_fd_query and prod == "Fixed Deposit / Term Deposits" and doc_type == "rate_sheet":
                rrf_scores[idx] += 0.025
            if not is_nri_query and prod == "NRI / NRE / NRO / FCNR Deposits":
                rrf_scores[idx] *= 0.35
            if not is_loan_query and src == "Assets_KB.docx":
                rrf_scores[idx] *= 0.35
            if is_mf_query and ("arn-" in ch.get("content", "").lower() or "amfi" in ch.get("content", "").lower()):
                rrf_scores[idx] += 0.025

            if requested_variant:
                if prod == requested_variant:
                    rrf_scores[idx] += 0.022
                elif prod == "AU Savings Accounts & Slabs" and is_rate_or_fee_query:
                    rrf_scores[idx] += 0.014
                elif prod.startswith("AU ") and "Savings" in prod and prod != requested_variant and doc_type == "product_kb":
                    # Prevent specialized variant rules (e.g. Royale CS zero balance or Vikaas Rs 5000 credit) from bleeding
                    rrf_scores[idx] *= 0.40
            else:
                # Generic savings/rate query without naming Vikaas or Royale CS: de-prioritize niche variant rules
                if prod in {"AU Royale CS Savings Account", "AU Vikaas Savings Account"} and doc_type == "product_kb":
                    rrf_scores[idx] *= 0.40

        ranked_candidates = sorted(rrf_scores.keys(), key=lambda i: rrf_scores[i], reverse=True)
        top_indices: list[int] = []
        seen_sigs: set[str] = set()
        for idx in ranked_candidates:
            sig = re.sub(r"\s+", " ", self.chunks[idx]["content"][:180].lower()).strip()
            if sig in seen_sigs:
                continue
            seen_sigs.add(sig)
            top_indices.append(idx)
            if len(top_indices) >= top_k:
                break

        if not top_indices:
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            idx_data = json.loads(KB_INDEX_PATH.read_text(encoding="utf-8")) if KB_INDEX_PATH.exists() else {}
            return {
                "citations": [s["source_file"] for s in idx_data.get("sources", [])],
                "highlights": idx_data.get("official_highlights", {}),
                "results": [],
                "latency_ms": elapsed_ms,
                "retrieval_mode": "hybrid-bm25-semantic-rrf",
            }

        grouped: dict[str, list[str]] = {}
        citations: list[str] = []
        chunk_meta: list[dict[str, Any]] = []
        for idx in top_indices:
            ch = self.chunks[idx]
            src = ch["source_file"]
            if src not in citations:
                citations.append(src)
            limit = 2600 if (ch.get("type") == "table" or ch.get("doc_type") == "rate_sheet") else 1200
            discont_tag = " [DISCONTINUED]" if ch.get("is_discontinued") else ""
            grouped.setdefault(src, []).append(f"[{ch['title']} | {ch.get('product_name', '')}{discont_tag}] {ch['content'][:limit]}")
            chunk_meta.append({
                "source_file": src,
                "product_name": ch.get("product_name"),
                "doc_type": ch.get("doc_type"),
                "is_discontinued": ch.get("is_discontinued"),
            })

        results = [{"source_file": src, "excerpts": excerpts} for src, excerpts in grouped.items()]
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return {
            "citations": citations,
            "metadata": chunk_meta,
            "results": results,
            "latency_ms": elapsed_ms,
            "retrieval_mode": "hybrid-bm25-semantic-rrf",
        }


_RETRIEVER: HybridKBRetriever | None = None


def get_retriever(force_reload: bool = False) -> HybridKBRetriever:
    """Return cached singleton HybridKBRetriever."""
    global _RETRIEVER
    if _RETRIEVER is None or force_reload:
        _RETRIEVER = HybridKBRetriever()
    return _RETRIEVER
