# AU Sankalp

Multilingual voice and chat banking assistant · AU Small Finance Bank Hackathon · UC3

A customer checks their balance, then asks, *"Can I open an FD from this account?"* AU Sankalp remembers which account they mean, looks up fixed deposit (FD) rates, and guides them through a simulated booking. If they need a specialist, the assistant passes along the context of the call.

Customers can speak or type in multiple languages and mix them in one request, such as *"Mere account ka balance kya hai?"* The examples in this guide cover English, Hindi, Hinglish, Gujarati, and Marathi. Sankalp's speech models support additional languages.

> **Demo environment.** All customer records and banking operations use a mock core banking system. Use only the synthetic test data below. Keep real account details, passwords, PINs, CVVs, and OTPs out of the demo.

## Table of Contents

- [What the Assistant Handles](#what-the-assistant-handles)
- [Language Coverage](#language-coverage)
- [Run Locally](#run-locally)
- [Try the Demo](#try-the-demo)
- [Sample Prompts in Other Languages](#sample-prompts-in-other-languages)
- [Architecture](#architecture)
- [Authentication](#authentication)
- [Benchmarks and Reports](#benchmarks-and-reports)
- [Stored Data](#stored-data)

## What the Assistant Handles

| Customer request | How Sankalp responds |
| :--- | :--- |
| *"What rates are available for a six-month FD?"* | Searches the supplied bank documents for the applicable terms and rates. |
| *"How much is in my salary account?"* | Verifies the caller and retrieves the balance from the mock bank. |
| *"Is online shopping enabled on my debit card?"* | Checks the card's e-commerce setting. A request to change it requires separate confirmation. |
| *"Can someone help me with this deposit?"* | Routes the call to a specialist with a summary of the request and steps already taken. |

## Language Coverage

Beyond the examples in this guide, both speech models support Bengali, Kannada, Malayalam, Odia, Punjabi, Tamil, and Telugu.

| Capability | Model | Language support |
| :--- | :--- | :--- |
| Transcribing spoken requests | Saaras v4 | 23 languages, including 22 Indian languages and English |
| Reading replies aloud | Bulbul v3 | 11 languages, including 10 Indian languages and English |

These counts describe the speech models. Text chat bypasses both models. For end-to-end performance, check which languages and banking tasks the benchmark suite tested.

## Run Locally

Run the commands below from the repository root in Windows PowerShell. You need Python with `venv`, Node.js with npm, Chrome or Edge, and API keys for Groq and Sarvam AI. Have the supplied knowledge-base documents and mock customer workbook available before loading the data.

### 1. Install dependencies

Skip this step if both services already have their dependencies installed. The commands check for a Python requirements file in `backend/` and then in the repository root.

```powershell
python -m venv .\backend\venv

if (Test-Path .\backend\requirements.txt) {
    .\backend\venv\Scripts\python.exe -m pip install -r .\backend\requirements.txt
} elseif (Test-Path .\requirements.txt) {
    .\backend\venv\Scripts\python.exe -m pip install -r .\requirements.txt
} else {
    throw "No requirements.txt found. Install the project's Python dependencies in backend\venv before continuing."
}

npm --prefix frontend install
```

### 2. Configure the backend

Create the local environment file once. This command preserves an existing configuration.

```powershell
if (-not (Test-Path .\backend\.env)) {
    Copy-Item .\backend\.env.example .\backend\.env
}
```

Set these values in `backend/.env`.

| Variable | Used for |
| :--- | :--- |
| `GROQ_API_KEY` | Intent recognition and tool calling with `openai/gpt-oss-120b` |
| `SARVAM_API_KEY` | Speech recognition with `saaras:v4` and speech synthesis with `bulbul:v3` |
| `DB_ENCRYPTION_KEY` | Encryption at rest with the configured SQLCipher or Fernet backend |

Keep the environment file private. Reuse the same encryption key when reopening an existing demo database.

### 3. Prepare the knowledge base and mock bank

Run each command separately. The first processes the four supplied product and rate documents into `data/kb_clean/`. The second loads the synthetic customer records into the mock banking database.

```powershell
.\backend\venv\Scripts\python.exe -m backend.kb_sync
.\backend\venv\Scripts\python.exe -m backend.db_loader
```

### 4. Start both services

Terminal 1 — FastAPI backend:

```powershell
.\backend\venv\Scripts\python.exe -m uvicorn backend.main:app `
    --host 127.0.0.1 --port 8000 --reload --reload-include "*.py" `
    --reload-exclude "*.db*" --reload-exclude "*.wav" `
    --reload-exclude "*.webm" --reload-exclude "*.json"
```

Terminal 2 — React and Vite frontend:

```powershell
npm --prefix frontend run dev
```

Open `http://localhost:5173` in Chrome or Edge. Choose **Start Inbound Call** and allow microphone access, or type a question in chat. Keep both terminals running.

## Try the Demo

### Synthetic customer

| Field | Test value |
| :--- | :--- |
| Customer | Pratik Kumawat |
| Registered mobile | `9876543210` |
| Customer ID (CIF) | `CIF9999` |
| Trial OTP | `123456` |
| Secondary verification | `1996-05-14` or `pratik.kumawat@example.com` |
| AU Royale Savings | Ending in `4521` · ₹1,48,500 |
| AU Salary | Ending in `4512` · ₹62,000 |
| Debit card | Ending in `9999` · E-commerce disabled |
| Credit card | Ending in `6712` |
| Existing fixed deposit | ₹2,50,000 at 7.25% |

### From a balance enquiry to a fixed deposit

Start with the original test balances. Complete the simulated verification prompts when asked. The last step tests whether a specialist can pick up the conversation in Hinglish.

| Step | What to say | What to check |
| :--- | :--- | :--- |
| 1. Identify the account | *"What's my Royale savings account balance?"* | After verification, the assistant identifies the account ending in `4521` and reports ₹1,48,500. |
| 2. Keep the context | *"I want to open an FD from this account."* | The assistant carries the Royale account into the new request. |
| 3. Compare rates | *"I want to deposit ₹40,000. What rates can I get?"* | The assistant uses the supplied rate sheet to explain the available terms. |
| 4. Confirm the booking | *"Let's go with six months."* After the readback, say *"Yes, please book it."* | Check the account, amount, term, and rate before confirming. Wait for the mock bank's booking reference. |
| 5. Check the result | *"What's left in my savings account?"* | After one successful booking, Royale shows ₹1,08,500. The salary account stays at ₹62,000. |
| 6. Request a person | *"Mujhe isi FD ki maturity ke baare mein kisi se baat karni hai."* | Check that the deposits specialist receives the reason for the call and the relevant FD context. |

Try a cancellation too. Start another booking and say *"No, cancel it"* at the confirmation prompt. Check that the balance stays unchanged and no new FD appears.

## Sample Prompts in Other Languages

| Language | Prompt |
| :--- | :--- |
| Hindi | मेरे डेबिट कार्ड पर ऑनलाइन भुगतान चालू है क्या? |
| Gujarati (`gu-IN`) | મારી ફિક્સ્ડ ડિપોઝિટ ક્યારે પાકશે? |
| Marathi (`mr-IN`) | माझ्या पगार खात्यात किती पैसे आहेत? |

## Architecture

The React and TypeScript client sends voice and chat requests to FastAPI. The model identifies the request and proposes a tool call. Backend rules determine which records the session can read and which changes it can make in the SQLite mock bank.

```mermaid
flowchart TD
    V[Browser microphone] --> STT[Sarvam speech recognition]
    STT --> A[FastAPI conversation handler]
    C[Text chat] --> A
    A <--> L[Groq tool calling]
    A --> K[Product and rate search]
    A --> G[SessionGuard and action checks]
    G --> B[(Mock banking database)]
    A --> H[Human handoff with context]
    K --> R[Response]
    B --> R
    H --> R
    R --> T[Chat reply]
    R --> S[Sarvam voice reply]
```

### Voice sessions

Starting a call activates the browser's `AudioContext` and connects to `ws://localhost:8000/ws/call`. A heartbeat runs every 15 seconds. The client uses `session_id` to resume a session after reconnecting.

Voice activity detection adapts to background noise. A 200 ms guard helps distinguish a deliberate interruption from a short sound while Sankalp is speaking.

After 18 seconds of silence, Sankalp checks whether the caller is still there. It closes the call after another 10 seconds without a response.

### Hybrid retrieval for product and rate questions

Sankalp uses retrieval-augmented generation (RAG) for product questions. It indexes the supplied DOCX and PDF files covering deposits, loans, investments, insurance, and rates. BM25 keyword search (`rank_bm25.BM25Okapi`) and TF-IDF cosine similarity each rank the passages. Reciprocal Rank Fusion combines both lists and selects four passages for the answer.

The project's reported 4–5 ms figure covers document retrieval only. A full voice turn also includes speech recognition, model inference, any banking calls, and speech synthesis.

## Authentication

`SessionGuard` tracks verification independently of the language model. The default sequence is `UNVERIFIED → ASK_MOBILE → ASK_CIF → ASK_OTP → AUTHENTICATED`.

| Situation | Expected behaviour |
| :--- | :--- |
| The caller forgets their CIF | Continue to the simulated OTP step. |
| The OTP is unavailable or three attempts fail | Enter `SECONDARY_AUTH` and use the test date of birth or email. |
| More than one account or card could match | Ask the caller which one they mean before continuing. |
| The caller requests a sensitive change | Check authorisation, read back the details, and obtain explicit confirmation. Report success only after the mock bank confirms the change. |
| The request needs a specialist | Transfer the conversation with a summary of the request and the steps already completed. |

The demo stores salted SHA-256 hashes of OTPs. Each OTP expires after 180 seconds. The trial credentials are public test values. Use only synthetic data when exercising fallback verification.

## Benchmarks and Reports

Run the suite from the repository root with the supplied test document at `data/raw/Test Cases.docx`.

```powershell
.\backend\venv\Scripts\python.exe -m backend.benchmark
```

The suite covers single-turn categories 1–8, multi-turn scenarios A–H, and six additional Gujarati and Marathi cases. It writes the parsed cases to `tests/scenarios.json` and the results to `data/benchmark_report.json`.

| Where to look | What to inspect |
| :--- | :--- |
| `data/benchmark_report.json` | Scenario outcomes, failures, and measured results from the run |
| `turn_metrics` | Latency for individual conversation turns |
| `/api/reports/summary` | Aggregate interaction report |
| `/api/audit/{session_id}/export` | Audit record for a particular session. Replace `{session_id}` with the session being reviewed. |

The two API paths use the local backend at `http://127.0.0.1:8000`. When sharing benchmark results, include the test set, language breakdown, failures, and whether the run included audio processing.

## Stored Data

Sankalp masks personal identifiers in conversation records. The backend uses SQLCipher (`sqlcipher3`, AES-256) or Fernet field-level encryption for transcripts, recording paths, and audit logs. Audio files need separate protection. Review screen recordings and exports for exposed identifiers before sharing them. Keep local databases, recordings, audit exports, and API keys out of public commits.
