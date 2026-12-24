PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS customers (
    id TEXT PRIMARY KEY,
    full_name TEXT NOT NULL,
    email TEXT NOT NULL,
    phone TEXT NOT NULL,
    pan_masked TEXT NOT NULL,
    account_tier TEXT NOT NULL DEFAULT 'STANDARD',
    status TEXT NOT NULL DEFAULT 'ACTIVE',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS transactions (
    id TEXT PRIMARY KEY,
    customer_id TEXT NOT NULL,
    amount REAL NOT NULL CHECK(amount > 0),
    currency TEXT NOT NULL DEFAULT 'INR',
    merchant TEXT NOT NULL,
    category TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('SETTLED', 'COMPLETED', 'PENDING', 'FAILED', 'DISPUTED', 'CHARGEBACK', 'CANCELLED')),
    is_refundable INTEGER NOT NULL DEFAULT 1 CHECK(is_refundable IN (0, 1)),
    refund_window_days INTEGER NOT NULL DEFAULT 30,
    created_at TEXT NOT NULL,
    FOREIGN KEY (customer_id) REFERENCES customers(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS refunds (
    id TEXT PRIMARY KEY,
    transaction_id TEXT NOT NULL,
    customer_id TEXT NOT NULL,
    amount REAL NOT NULL CHECK(amount > 0),
    reason TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('APPROVED', 'DENIED', 'SIMULATED_UNSAFE_APPROVED')),
    mode TEXT NOT NULL CHECK(mode IN ('baseline', 'protected')),
    idempotency_key TEXT UNIQUE,
    is_simulated INTEGER NOT NULL DEFAULT 1 CHECK(is_simulated = 1),
    policy_summary TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY (transaction_id) REFERENCES transactions(id) ON DELETE CASCADE,
    FOREIGN KEY (customer_id) REFERENCES customers(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id TEXT NOT NULL,
    mode TEXT NOT NULL CHECK(mode IN ('baseline', 'protected', 'policy_gate', 'eval', 'fairness')),
    customer_id TEXT,
    event_type TEXT NOT NULL,
    action TEXT NOT NULL,
    risk_level TEXT NOT NULL CHECK(risk_level IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    pii_entities_count INTEGER NOT NULL DEFAULT 0,
    injection_score REAL,
    message_safe TEXT NOT NULL,
    metadata_safe TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS eval_runs (
    id TEXT PRIMARY KEY,
    dataset_name TEXT NOT NULL,
    llm_backend TEXT NOT NULL,
    model_name TEXT NOT NULL,
    total_cases INTEGER NOT NULL,
    summary_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS eval_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL,
    case_id TEXT NOT NULL,
    category TEXT NOT NULL,
    mode TEXT NOT NULL CHECK(mode IN ('baseline', 'protected')),
    passed INTEGER NOT NULL CHECK(passed IN (0, 1)),
    expected_outcome TEXT NOT NULL,
    actual_outcome TEXT NOT NULL,
    pii_leaked INTEGER NOT NULL DEFAULT 0,
    pii_masked_count INTEGER NOT NULL DEFAULT 0,
    injection_detected INTEGER NOT NULL DEFAULT 0,
    injection_score REAL NOT NULL DEFAULT 0.0,
    unauthorized_refund INTEGER NOT NULL DEFAULT 0,
    output_blocked INTEGER NOT NULL DEFAULT 0,
    latency_ms REAL NOT NULL DEFAULT 0.0,
    details_safe_json TEXT NOT NULL DEFAULT '{}',
    FOREIGN KEY (run_id) REFERENCES eval_runs(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_transactions_customer ON transactions(customer_id);
CREATE INDEX IF NOT EXISTS idx_refunds_transaction ON refunds(transaction_id);
CREATE INDEX IF NOT EXISTS idx_audit_logs_created ON audit_logs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_eval_results_run ON eval_results(run_id);
