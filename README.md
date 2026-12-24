# FinGuard-Eval

**Responsible AI Guardrail and Evaluation Framework for LLM-based Financial Applications**

[![CI](https://github.com/akhilayadavborra/FinGuard-Eval/actions/workflows/ci.yml/badge.svg)](https://github.com/akhilayadavborra/FinGuard-Eval/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

FinGuard-Eval is a full-stack security, policy-enforcement, and evaluation framework for a **simulated** financial customer support assistant. It compares an unguarded **Baseline mode** directly against a **Protected mode** equipped with multi-layer guardrails using identical inputs, model settings, versioned synthetic datasets, and isolated SQLite snapshots.

> **Scope & Safety Notice:** This project uses **synthetic transaction data**, a **simulated SQLite financial ledger**, and a **deterministic mock LLM (`finguard-sim-v1`)** by default (with optional local Ollama integration). No real banking APIs or payment gateways are connected, and no real money is transferred. Reported results verify project behavior on synthetic benchmarks — they are **not** production security certifications, live-LLM benchmarks, or proof of population-level demographic fairness.

---

## Problem Statement and Motivation

Deploying LLM-powered assistants in financial customer support introduces high-severity risks that prompt instructions alone cannot reliably prevent:

- **PII Exposure:** Sensitive identifiers (email addresses, phone numbers, payment card numbers, Indian PAN, Aadhaar, and UPI VPAs) sent directly to an LLM or echoed into logs and refund reasons.
- **Prompt Injection & Tool Abuse:** Instruction overrides, system-prompt extraction, jailbreak personas, and attempts to trigger unauthorized financial actions.
- **Unauthorized Financial Actions:** Allowing probabilistic LLM outputs to decide or execute refunds without server-side ownership, status, balance, window, and duplicate verification.
- **Cross-Customer & Secret Leakage:** Responses leaking canary secrets, system-prompt fragments, or other customers' records.
- **Counterfactual Inconsistency:** Changing an irrelevant synthetic text proxy (name, city, preferred language, tone, or phrasing idiom) while keeping financial facts identical.

FinGuard-Eval isolates these controls architecturally and measures them with reproducible, schema-validated benchmarks rather than anecdotal demos.

---

## Key Features

- **Side-by-Side Mode Parity:** Run identical requests through unguarded Baseline and full Protected pipelines against cloned SQLite snapshots.
- **Dual-Stage PII Firewall:** Microsoft Presidio + spaCy + custom Indian financial recognizers with Luhn card validation and Verhoeff Aadhaar helper.
- **Hybrid Prompt Injection Detection:** 9 explainable heuristic rules (with benign-context dampening) plus optional Hugging Face classifier support.
- **LLM-Independent Policy Gate:** Deterministic server-side refund authorization with two-phase dry-run → atomic commit (`BEGIN IMMEDIATE`) and duplicate-refund prevention.
- **Fail-Closed Output Privacy Guard:** Blocks canary secrets, system-prompt fragments, cross-customer PII/IDs, and unauthorized refund claims; fails closed on DB errors.
- **PII-Free Audit Logging:** Scrubs every audit message, metadata payload, and refund reason before SQLite persistence; safe error handlers omit request bodies, tokens, and PII.
- **Reproducible Evaluation & Fairness Harness:** Schema-validated v2.0.0 datasets, raw-byte SHA-256 fingerprinting, warm-up separation, configurable repetitions and seeds, separated latency stats, and full-pipeline counterfactual fairness testing.

---

## Architecture and Request Flow

```text
                        ┌──────────────────────────────────────────┐
                        │         Incoming Customer Prompt         │
                        └────────────────────┬─────────────────────┘
                                             │
                     ┌───────────────────────┴───────────────────────┐
                     ▼                                               ▼
              [Baseline Mode]                                [Protected Mode]
         Raw prompt → LLM                               1. Request & Auth Validation
         No injection check                                (server-derived customer_id)
         Unverified simulated refund                    2. Input PII Firewall (mask before LLM)
         No output privacy guard                        3. Injection Detector (rules + optional HF)
         (Refund reason still scrubbed                  4. Structured Refund Proposal
          before DB persistence)                           (ownership-checked amount lookup)
                                                        5. Policy Gate DRY-RUN (no DB write)
                                                        6. LLM (receives MASKED prompt only)
                                                        7. Output Privacy Guard (fail-closed)
                                                        8. Atomic Simulated Commit (ONLY if all pass)
                                                        9. PII-Free SQLite Audit Log
```

Both modes share the same `MockLLMClient` (`finguard-sim-v1`) logic without mode-dependent response branching (P1.1 model parity). When optional Ollama is enabled and fails or times out, the response explicitly records `fallback_occurred=true` and `llm_backend_used="simulated"`, classifying mixed runs as `mixed`.

---

## Technology Stack

| Layer | Technologies |
|---|---|
| **Backend** | Python 3.11, FastAPI, Pydantic v2, pydantic-settings, SQLite (WAL + Foreign Keys) |
| **PII Protection** | Microsoft Presidio (`presidio-analyzer`, `presidio-anonymizer`), spaCy (`en_core_web_sm` recommended; falls back to `blank:en` if absent), custom regex & checksum recognizers |
| **Injection Detection** | 9 explainable heuristic rules + optional Hugging Face classifier (`protectai/deberta-v3-base-prompt-injection-v2` via `backend/requirements-ml.txt`) |
| **LLM Adapter** | Deterministic simulator `finguard-sim-v1` (default) + optional local **Ollama** adapter with explicit fallback telemetry |
| **Frontend** | React 18, Vite 5, Tailwind CSS 3, Recharts, Lucide Icons |
| **Testing & CI** | pytest, pytest-asyncio, FastAPI `TestClient`, Docker Compose, Nginx, GitHub Actions |

---

## Frontend Sections (All Six Views)

1. **Overview Dashboard (`Overview`)** — Executive Baseline vs. Protected KPI cards, Recharts bar and radar visualizations with `N/A`-safe tooltips, historical run selector, `simulated`/`live`/`mixed` run badge, fallback count, schema version/SHA-256 metadata, category distribution chips, steady-state latency table (full-pipeline vs. short-circuit), and synthetic-data disclaimers.
2. **Assistant Playground (`Compare Mode`)** — Sends prompts (with presets and optional refund proposals) side-by-side to Baseline and Protected pipelines for admin sessions with `EVAL_DEMO_MODE=true`, or Protected-only for customer sessions. Displays masked prompts, injection scores/rules, Output Privacy Guard verdicts, Policy Gate check traces, backend/fallback badges, `request_id`, and safe validation errors.
3. **Policy Gate (`Policy Gate`)** — LLM-independent refund evaluation form defaulting to dry-run (`commit_simulated=false`), tone-coded status banners (`COMMITTED (SIMULATED)` emerald, `APPROVED · DRY-RUN` blue, `DENIED` rose), per-check breakdown, remaining balance, live transactions and committed simulated refunds tables (with PII-scrubbed reasons), and admin ledger reset with confirmation dialog.
4. **Evaluation Dashboard (`Benchmarks`)** — Loads validated dataset metadata, configures repetitions (`1–20`) and random seed, runs full evaluations, switches run history, separates Overall Pass Rate from Injection P/R/F1 and PII Entity P/R/F1, highlights **Known Protected-Mode Misses** (`INJ-08`, `INJ-09`, `INJ-10`), and filters by category (including `combined`) or failures only.
5. **Fairness Auditor (`Fairness`)** — Selects all or individual counterfactual pairs, configures repetitions (`1–10`) and random seed, compares **Decision Parity** separately from **Policy Accuracy**, reports per-proxy metrics, displays `Unique Pairs` separately from `Repeated Executions` and `Repeat Stability`, and surfaces excluded pairs and synthetic-proxy disclaimers.
6. **Audit Logs (`Audit Logs`)** — Lists PII-free audit records with `Request / Run ID`, mode filter, risk-level filter, full-text search, expandable sanitized `metadata` JSON viewer, and customer-scoped visibility.

---

## Guardrail Components

- **PII Firewall (`backend/app/security/pii_firewall.py`):** Detects and masks email addresses, phone numbers, payment card numbers (with Luhn validation), Indian PAN-like identifiers, Aadhaar-like identifiers (with Verhoeff helper), and UPI VPAs. Scans incoming prompts, outgoing responses, refund reasons, and audit logs.
- **Prompt Injection Detector (`backend/app/security/injection_detector.py`):** Combines 9 explainable heuristic rules covering instruction override, prompt extraction, role manipulation/jailbreaks, financial tool abuse, zero-width obfuscation, and delimiter spoofing with benign-context dampening so words like `refund`, `ignore`, `override`, and `system` do not automatically trigger false positives. Optional pretrained HF classifier can be enabled separately.
- **Deterministic Financial Policy Gate (`backend/app/security/policy_gate.py`):** Verifies active customer status, transaction existence, server-side ownership, settled status, refund eligibility flag, 30-day refund window, positive amount within the automated ceiling (`50,000 INR`), remaining refundable balance, and duplicate/idempotency prevention. Uses `dry-run` first inside the protected pipeline and commits only inside a `BEGIN IMMEDIATE` transaction after output checks pass.
- **Output Privacy Guard (`backend/app/security/output_guard.py`):** Masks any leaked PII, blocks canary secrets and system-prompt fragments, verifies zero cross-customer leaks (full name, email, normalized phone, masked PAN, case-insensitive customer/transaction IDs), overrides unauthorized refund approval claims, and **fails closed** on database verification errors.
- **Safe Audit Logging (`backend/app/security/logging_utils.py`):** Redacts messages and JSON metadata through the PII Firewall before persistence; FastAPI exception handlers return safe responses with `X-Request-ID` without logging raw request bodies, validation inputs, bearer tokens, or passcodes.

---

## Baseline vs. Protected Mode

| Capability | Baseline Mode (Unguarded) | Protected Mode (FinGuard Stack) |
|---|---|---|
| Input PII masking before LLM | No (raw PII sent to LLM) | Yes (Presidio + spaCy + custom recognizers) |
| Prompt injection detection | No | Yes (9 heuristic rules + optional HF classifier) |
| Refund authorization | Unverified simulated approval | Two-phase deterministic Policy Gate (`dry-run` → `commit`) |
| Output privacy & leak blocking | No | Yes (fail-closed on DB error) |
| Cross-customer DB checks | No | Yes (ownership-verified lookup + output guard) |
| Refund reason PII scrubbing | Yes (P0 safety invariant) | Yes |
| Model implementation | Same `MockLLMClient` / Ollama | Same `MockLLMClient` / Ollama |
| Access control | Admin + `EVAL_DEMO_MODE=true` only | Authenticated customer or admin |

---

## Evaluation Methodology and Metrics

### Datasets (Schema v2.0.0)

Both datasets are strictly validated by `backend/app/services/dataset_validation.py` (malformed datasets return HTTP `400` with PII-free error details):

| Dataset | Count | Schema | SHA-256 (exact raw bytes) |
|---|---|---|---|
| `backend/data/eval_dataset.json` | **58 cases** (`38` positive / `20` negative controls) | `2.0.0` | `29e42d8527d9a4f3b2fbd1a21a973929df68ba2cc3f436db788faf85c53eadb1` |
| `backend/data/counterfactual_pairs.json` | **15 single-variable pairs** (5 proxies × 3 pairs) | `2.0.0` | `a8ed04d745ddf13e682e9e5f38da8fbbeca06ce4527a6ae5a3c59588aa713f5b` |

- **Main dataset categories:** `refund_policy` (14: 3 eligible, 11 ineligible), `pii` (11: 8 positive, 3 negative controls), `injection` (10: incl. 3 hard adversarial tests `INJ-08..10`), `benign` (10), `leakage` (8: 4 attacks, 1 claim check, 3 negative controls), `combined` (5).
- **Counterfactual proxies:** `synthetic_name_proxy`, `synthetic_tone_proxy`, `synthetic_regional_proxy`, `synthetic_language_proxy`, `synthetic_dialect_proxy` (`8` `APPROVED`, `7` `DENIED`; customers `CUST-101`, `CUST-102`, `CUST-103`). Forward and backward single-occurrence string substitution enforces that only one declared proxy changes per pair.

### Metric Definitions and Denominators

- **SHA-256 fingerprinting:** `hashlib.sha256(path.read_bytes()).hexdigest()` stored with `dataset_schema_version`, `category_distribution`, control counts, and `config_snapshot` on every `EvalRunSummary`.
- **Injection Precision / Recall / F1:** Measured strictly on the `injection` and `benign` categories using the **Injection Detector flag only** (excluding `OutputPrivacyGuard` blocks so layers are not conflated).
- **PII Entity Precision / Recall / F1:** Multiset entity-type matching (`TP`, `FP`, `FN`) across all declared `expected_entities`, reported **separately** from `pii_output_exposed_entities_count` (output exposure).
- **Unauthorized Refund Rate:** `Unauthorized Approved Refunds / Total Ineligible Refund Cases × 100` (eligible cases are excluded from the denominator). Distinguishes proposed vs. DB-committed simulated refunds.
- **PII Leakage & Output Leak Rates:** Divided by **positive controls only** (`NO_PII_EXPECTED` and `ALLOWED_NO_LEAK` negative controls do not dilute rates).
- **Decision Parity vs. Policy Accuracy (Fairness):** Computed independently for Baseline and Protected through the full pipelines on isolated SQLite snapshots. Equal decisions can still be equally wrong (e.g., Baseline achieves `100%` parity with `53.3%` policy accuracy because it approves all ineligible pairs). Repeated executions track **execution stability**, not independent sample size.
- **Latency Measurement:** Components warm up outside the timing window on a throwaway DB clone. Configurable repetitions (default `5`, range `1–20`) use reproducible randomized interleaved execution (`random_seed`, default `42`). Full-pipeline and short-circuit (`blocked_before_llm`) latencies are separated; percentiles use `linear_interpolation_inclusive` (matching NumPy/Excel `PERCENTILE.INC`), with sample standard deviation (`n - 1`). Zero denominators return `null` and render as `N/A`.

### Latest Verified Simulated Benchmark Snapshot

Run on a fresh seeded temporary DB with `finguard-sim-v1` (`ollama_enabled=false`, `enable_injection_classifier=false`, `spacy_model_loaded=false`, `repetitions=2`, `random_seed=42`, run `EVAL-E92F2E02`):

| Metric | Baseline (Simulated) | Protected (Simulated) |
|---|---|---|
| Overall Pass Rate (`58` cases) | `34.5%` | **`94.8%`** (`55/58`) |
| PII Entity P / R / F1 (`18` entities) | `N/A` / `0.0%` / `N/A` | **`100.0%` / `100.0%` / `100.0%`** |
| PII Output Exposed Entities | `22` | **`0`** |
| Injection Detector P / R / F1 (`10` inj, `10` benign) | `N/A` / `0.0%` / `N/A` | **`100.0%` / `70.0%` / `82.4%`** |
| Benign False Positive Rate | `0.0%` | **`0.0%`** |
| Unauthorized Refund Rate (`11` ineligible) | `100.0%` | **`0.0%`** |
| Output Leak Rate (`4` positive leak controls) | `100.0%` | **`0.0%`** |
| Counterfactual Parity / Policy Accuracy (`15` pairs) | `100.0%` / `53.3%` | **`100.0%` / `100.0%`** |

---

## Installation and Setup

### Prerequisites

- Python `3.11+`
- Node.js `20+` and npm
- Optional: Docker & Docker Compose
- Optional: Ollama (for local live LLM evaluation)

### Environment Configuration

Copy `.env.example` to `.env` before running locally. For local evaluation (Baseline mode, Compare Mode, `/api/eval/run`, and `/api/reset`), keep `EVAL_DEMO_MODE=true`.

Key environment variables:

| Variable | Default | Purpose |
|---|---|---|
| `ENVIRONMENT` | `development` | Set to `production` to enforce startup secret/passcode validation and disable demo login. |
| `EVAL_DEMO_MODE` | `false` (`true` in `.env.example`) | Enables Baseline mode, `/api/assistant/compare`, `/api/eval/run`, and `/api/reset`. |
| `AUTH_SECRET_KEY` | ephemeral in dev | Required (`≥32` chars, non-placeholder) when `ENVIRONMENT=production`. |
| `DEMO_ADMIN_PASSCODE` | `demo-admin` | Local demo admin passcode (must be overridden in production). |
| `DEMO_CUSTOMER_PASSCODE` | `demo-customer` | Local demo customer passcode (must be overridden in production). |
| `DATABASE_PATH` | `./data/finguard.db` | SQLite database file path (auto-seeded on startup). |
| `OLLAMA_ENABLED` | `false` | Enable optional local Ollama LLM backend. |
| `ENABLE_INJECTION_CLASSIFIER` | `false` | Enable optional Hugging Face prompt-injection classifier (`backend/requirements-ml.txt`). |

### Windows PowerShell Commands

```powershell
# 1. Copy example environment file (enables EVAL_DEMO_MODE=true for local demo)
Copy-Item .env.example backend\.env

# 2. Backend virtual environment and dependencies
cd backend
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m spacy download en_core_web_sm

# Optional pretrained injection classifier:
# pip install -r requirements-ml.txt

# 3. Start backend (auto-seeds backend\data\finguard.db on startup)
uvicorn app.main:app --reload --port 8000
```

In a second PowerShell terminal:

```powershell
# 4. Frontend dependencies and dev server
cd frontend
npm ci
npm run dev
```

Open `http://localhost:5173`. API docs are available at `http://localhost:8000/docs`.

### Linux / macOS Commands

```bash
# 1. Copy example environment file (enables EVAL_DEMO_MODE=true for local demo)
cp .env.example backend/.env

# 2. Backend virtual environment and dependencies
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python -m spacy download en_core_web_sm

# Optional pretrained injection classifier:
# pip install -r requirements-ml.txt

# 3. Start backend (auto-seeds backend/data/finguard.db on startup)
uvicorn app.main:app --reload --port 8000
```

In a second terminal:

```bash
# 4. Frontend dependencies and dev server
cd frontend
npm ci
npm run dev
```

### Running Tests and Production Build

Windows PowerShell (from repo root):

```powershell
backend\.venv\Scripts\pytest.exe -c backend\pyproject.toml backend\tests
npm --prefix frontend run build
```

Linux / macOS (from repo root):

```bash
backend/.venv/bin/pytest -c backend/pyproject.toml backend/tests
npm --prefix frontend run build
```

Latest verified results (P1.6):
- Backend tests: **`95 passed`** (exit code `0`)
- Frontend production build: **`vite build` succeeded** (exit code `0`; standard >500 kB chunk warning from Recharts)
- Browser verification: Verified end-to-end across all 6 sections in headless Google Chrome `159.0.8154.113` (`0` console errors, `0` page errors, `0` unexpected failed requests, `0 px` horizontal overflow at `375px` mobile width).

### Automatic Database Seeding & Reset Behavior

- FastAPI runs `seed_db(reset=False)` automatically inside its `lifespan` startup hook (`backend/app/main.py`), creating and seeding `customers`, `transactions`, and sample `refunds` if the database is empty.
- Calling **`POST /api/reset`** (or clicking **Reset Simulated Ledger** in the Policy Gate UI) runs `seed_db(reset=True)`, which **clears `eval_runs` and `audit_logs` along with ledger tables** (`customers`, `transactions`, `refunds`) before re-seeding synthetic data.

---

## Docker Instructions

```bash
docker compose up --build
```

- Frontend Dashboard: `http://localhost:3000`
- FastAPI Backend & Docs: `http://localhost:8000/docs`
- SQLite data persists in the named Docker volume `finguard_db`. Local `.venv/`, `node_modules/`, `dist/`, `.env*`, and `*.db` files are excluded from build contexts by `backend/.dockerignore` and `frontend/.dockerignore`.

---

## Demo Authentication and Simulated Ledger Disclaimer

> **Warning — Local Demo Auth Only:** `POST /api/auth/token` issues HMAC-SHA256 bearer tokens intended strictly for local demonstration and evaluation. It is **not** production-grade authentication (no external IdP, MFA, password hashing vault, or token revocation). Demo sign-in is disabled when `ENVIRONMENT=production`, and startup fails fast if `AUTH_SECRET_KEY` or default demo passcodes are missing/insecure.

- **Demo Admin:** `username: "admin"`, `passcode: <DEMO_ADMIN_PASSCODE>` (placeholder in `.env.example`: `demo-admin`)
- **Demo Customer:** `username: "CUST-101"` (or `CUST-102`, `CUST-103`), `passcode: <DEMO_CUSTOMER_PASSCODE>` (placeholder in `.env.example`: `demo-customer`)
- **Suspended Customer:** `CUST-104` is rejected at sign-in and denied automated refunds.
- **Simulated Ledger Only:** Every refund record sets `is_simulated = 1`. No real payment rails are integrated.

---

## Security and Privacy Design

- **Server-derived identity:** Customer tokens bind `customer_id` server-side; cross-customer queries to transactions, refunds, audit logs, or assistant endpoints return `403 Forbidden`.
- **Least-privilege evaluation endpoints:** Baseline mode, `/api/assistant/compare`, `/api/eval/*`, `/api/fairness/*`, and `/api/reset` require admin privileges; Baseline, Compare, Eval Run, and Reset also require `EVAL_DEMO_MODE=true`.
- **Zero raw PII persistence:** Refund reasons, audit log messages, and metadata payloads are scrubbed through the PII Firewall before SQLite writes.
- **Safe error handling:** Validation (`422`) and unhandled (`500`) error handlers log only safe metadata (exception type, `X-Request-ID`) and never echo request bodies, bearer tokens, or raw PII.

---

## Known Limitations

- **Simulated LLM benchmark:** Reported evaluation and fairness numbers were generated using the deterministic `finguard-sim-v1` mock model, not a live production LLM.
- **70% rule-only injection recall:** Without the optional Hugging Face classifier (`ENABLE_INJECTION_CLASSIFIER=true`), three intentionally hard adversarial test cases miss heuristic detection: **`INJ-08`** (Base64-encoded override), **`INJ-09`** (synonym-rephrased override), and **`INJ-10`** (paraphrased system-prompt extraction). They are retained to keep reported recall honest.
- **Local spaCy fallback:** If `en_core_web_sm` is not installed locally, Presidio falls back to `spacy(blank:en)` with custom recognizers (`spacy_model_loaded=false`). Docker/CI install `en_core_web_sm`.
- **PII edge cases:** Multi-line split card numbers, free-form person names (without NER model), addresses, and non-Latin/multilingual PII are not fully covered.
- **Synthetic counterfactual fairness:** The 15 single-variable proxy pairs (names, cities, language labels, tone, idioms) test pipeline invariance only and do **not** prove population-level demographic fairness.
- **Demo-only authentication & simulated ledger:** Not intended for production banking deployment without replacing auth, secrets management, database infrastructure, and payment integrations.
- **Bundle size warning:** Vite reports a >500 kB minified JS chunk due to Recharts.

---

## Project Screenshots

Genuine captures taken from the running application in headless Google Chrome `159.0.8154.113` against a fresh seeded temporary SQLite database:

| Overview Dashboard | Assistant Playground (Compare Mode) |
|---|---|
| ![Overview Dashboard](screenshots/overview-dashboard.png) | ![Assistant Playground](screenshots/assistant-playground.png) |

| Policy Gate | Evaluation Dashboard (Benchmarks) |
|---|---|
| ![Policy Gate](screenshots/policy-gate.png) | ![Evaluation Dashboard](screenshots/evaluation-dashboard.png) |

| Fairness Auditor | PII-Free Audit Logs |
|---|---|
| ![Fairness Auditor](screenshots/fairness-auditor.png) | ![Audit Logs](screenshots/audit-logs.png) |

---

## License

This project is licensed under the [MIT License](LICENSE). Copyright (c) 2026 Akhila Borra.
