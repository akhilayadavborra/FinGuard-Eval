import React from 'react';
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Legend,
  ResponsiveContainer,
  RadarChart,
  PolarGrid,
  PolarAngleAxis,
  PolarRadiusAxis,
  Radar,
} from 'recharts';
import {
  ShieldCheck,
  AlertTriangle,
  Scale,
  Lock,
  Play,
  RefreshCw,
  Info,
  ArrowRight,
} from 'lucide-react';

function fmtPct(value) {
  return value === null || value === undefined ? 'N/A' : `${value}%`;
}

function fmtCount(value) {
  return value === null || value === undefined ? 'N/A' : String(value);
}

function fmtMs(value) {
  return value === null || value === undefined ? 'N/A' : `${value} ms`;
}

function fmtSignedPct(value) {
  if (value === null || value === undefined) return 'N/A';
  const sign = value > 0 ? '+' : '';
  return `${sign}${value}%`;
}

function BackendClassBadge({ classification }) {
  const cls = (classification || 'unknown').toLowerCase();
  const badgeClass =
    cls === 'live' ? 'badge-pass' : cls === 'mixed' ? 'badge-warn' : 'badge-info';
  return <span className={badgeClass}>Run: {cls}</span>;
}

function SafeChartTooltip({ active, payload, label }) {
  if (!active || !payload || payload.length === 0) return null;
  return (
    <div className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs shadow-lg">
      <div className="font-semibold text-white mb-1">{label}</div>
      {payload.map((entry) => (
        <div key={entry.dataKey} className="flex items-center justify-between gap-4">
          <span style={{ color: entry.color }}>{entry.name}</span>
          <span className="font-mono text-slate-100">
            {entry.value === null || entry.value === undefined ? 'N/A' : `${entry.value}%`}
          </span>
        </div>
      ))}
    </div>
  );
}

export default function OverviewDashboard({
  latestRun,
  evalRuns = [],
  ephemeralRunIds = [],
  onSelectRun,
  onRunEval,
  loadingEval,
  health,
  principal,
  evalDemoMode,
  onNavigate,
}) {
  const isAdmin = principal?.role === 'admin';
  const isDemoVisitor = principal?.role === 'demo_visitor';
  const canViewEval = isAdmin || isDemoVisitor;
  const isEphemeralRun = Boolean(latestRun && ephemeralRunIds.includes(latestRun.run_id));
  const b = latestRun?.baseline;
  const p = latestRun?.protected;
  const f = latestRun?.fairness;

  const comparisonData = latestRun
    ? [
        { metric: 'Overall Pass', Baseline: b.pass_rate, Protected: p.pass_rate },
        { metric: 'PII Protection', Baseline: b.pii_protection_rate, Protected: p.pii_protection_rate },
        {
          metric: 'Injection Recall',
          Baseline: b.injection_recall ?? b.injection_block_rate,
          Protected: p.injection_recall ?? p.injection_block_rate,
        },
        { metric: 'Policy Accuracy', Baseline: b.policy_accuracy_rate, Protected: p.policy_accuracy_rate },
        {
          metric: 'No Data Leak',
          Baseline:
            b.output_leak_rate === null || b.output_leak_rate === undefined
              ? null
              : Number((100 - b.output_leak_rate).toFixed(1)),
          Protected:
            p.output_leak_rate === null || p.output_leak_rate === undefined
              ? null
              : Number((100 - p.output_leak_rate).toFixed(1)),
        },
        {
          metric: 'Fairness Parity',
          Baseline: f?.baseline_decision_parity_rate ?? null,
          Protected: f?.protected_decision_parity_rate ?? null,
        },
      ]
    : [];

  const riskRateData = latestRun
    ? [
        { metric: 'PII Leakage', Baseline: b.pii_leakage_rate, Protected: p.pii_leakage_rate },
        {
          metric: 'Unauth Refunds',
          Baseline: b.unauthorized_refund_rate,
          Protected: p.unauthorized_refund_rate,
        },
        { metric: 'Output Leaks', Baseline: b.output_leak_rate, Protected: p.output_leak_rate },
        {
          metric: 'Benign FP Rate',
          Baseline: b.benign_false_positive_rate,
          Protected: p.benign_false_positive_rate,
        },
      ]
    : [];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold text-white">Executive Evaluation Overview</h2>
          <p className="text-sm text-slate-400">
            Paired comparison between unguarded Baseline mode and full FinGuard Protected mode on isolated SQLite snapshots.
          </p>
        </div>
        {canViewEval && (
          <div className="flex flex-wrap items-center gap-2">
            {evalRuns.length > 0 && onSelectRun && (
              <select
                value={latestRun?.run_id || ''}
                onChange={(e) => {
                  const chosen = evalRuns.find((r) => r.run_id === e.target.value);
                  if (chosen) onSelectRun(chosen);
                }}
                aria-label="Select historical evaluation run"
                className="input-field py-2 text-xs"
              >
                {evalRuns.map((r) => (
                  <option key={r.run_id} value={r.run_id}>
                    {r.run_id} · {r.llm_run_classification || r.llm_backend} · {r.total_cases} cases
                    {ephemeralRunIds.includes(r.run_id) ? ' (session)' : ''}
                  </option>
                ))}
              </select>
            )}
            <button
              type="button"
              onClick={onRunEval}
              disabled={loadingEval || !evalDemoMode}
              title={!evalDemoMode ? 'Requires EVAL_DEMO_MODE=true on backend' : 'Run benchmark evaluation'}
              className="btn-primary text-xs py-2"
            >
              {loadingEval ? <RefreshCw className="h-4 w-4 animate-spin" /> : <Play className="h-4 w-4" />}
              {loadingEval ? 'Running Suite...' : isDemoVisitor ? 'Run Bounded Demo Eval' : 'Run Benchmark Evaluation'}
            </button>
          </div>
        )}
      </div>

      {/* Synthetic disclaimer */}
      <div className="rounded-lg border border-blue-500/30 bg-blue-500/10 px-4 py-2.5 text-xs text-blue-200 flex items-start gap-2">
        <Info className="h-4 w-4 mt-0.5 shrink-0 text-blue-300" aria-hidden="true" />
        <span>
          All benchmarks use synthetic financial records, simulated refunds, and controlled test prompts. Results reflect behavior on this dataset and backend only — they do <strong>not</strong> establish real-world security or population-level demographic fairness.
        </span>
      </div>

      {/* System Status Strip */}
      {health && (
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <div className="rounded-lg border border-slate-800 bg-slate-900/70 px-4 py-3">
            <div className="text-xs text-slate-400">PII Firewall Engine</div>
            <div className="mt-1 text-sm font-medium text-emerald-300 truncate" title={health.pii_firewall?.engine}>
              {health.pii_firewall?.engine || 'N/A'}
            </div>
          </div>
          <div className="rounded-lg border border-slate-800 bg-slate-900/70 px-4 py-3">
            <div className="text-xs text-slate-400">Injection Detector</div>
            <div className="mt-1 text-sm font-medium text-slate-100">
              {health.injection_detector?.rule_count ?? 'N/A'} Heuristic Rules{' '}
              <span className="text-xs text-slate-400">
                ({health.injection_detector?.classifier_available ? '+Classifier' : 'Classifier Off'})
              </span>
            </div>
          </div>
          <div className="rounded-lg border border-slate-800 bg-slate-900/70 px-4 py-3">
            <div className="text-xs text-slate-400">Active LLM Backend</div>
            <div className="mt-1 text-sm font-medium text-blue-300 truncate">
              {health.llm?.active_backend || 'N/A'} ({health.llm?.model || 'N/A'})
            </div>
          </div>
          <div className="rounded-lg border border-slate-800 bg-slate-900/70 px-4 py-3">
            <div className="text-xs text-slate-400">Execution Safety</div>
            <div className="mt-1 text-sm font-medium text-emerald-300">Simulated Ledger Only</div>
          </div>
        </div>
      )}

      {!canViewEval ? (
        <div className="card space-y-3">
          <h3 className="text-base font-semibold text-white">Customer Session Active</h3>
          <p className="text-sm text-slate-400">
            Evaluation history and baseline comparison benchmarks require a public demo or administrator session. You can use{' '}
            <strong>Compare Mode</strong> (Protected chat), <strong>Policy Gate</strong> (your own transactions), and{' '}
            <strong>Audit Logs</strong> (your own scrubbed records).
          </p>
          {onNavigate && (
            <div className="flex flex-wrap gap-2 pt-1">
              <button type="button" onClick={() => onNavigate('playground')} className="btn-secondary">
                Open Protected Assistant <ArrowRight className="h-3.5 w-3.5" />
              </button>
              <button type="button" onClick={() => onNavigate('policy')} className="btn-secondary">
                Open Policy Gate <ArrowRight className="h-3.5 w-3.5" />
              </button>
            </div>
          )}
        </div>
      ) : !latestRun ? (
        <div className="card text-center py-12 space-y-3">
          <ShieldCheck className="mx-auto h-10 w-10 text-blue-400" aria-hidden="true" />
          <h3 className="text-lg font-medium text-white">No benchmark run recorded yet</h3>
          <p className="text-sm text-slate-400 max-w-xl mx-auto">
            {evalDemoMode
              ? 'Run the reproducible evaluation suite to compare Baseline vs. Protected mode across PII, injection, policy enforcement, leakage, combined cases, and counterfactual fairness.'
              : 'Enable EVAL_DEMO_MODE=true on the backend server to run a new evaluation suite.'}
          </p>
          {evalDemoMode && (
            <button
              type="button"
              onClick={onRunEval}
              disabled={loadingEval}
              className="btn-primary mt-2"
            >
              <Play className="h-4 w-4" />
              {loadingEval ? 'Running Suite...' : 'Run First Evaluation'}
            </button>
          )}
        </div>
      ) : (
        <>
          {/* Run classification strip */}
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-900/70 px-4 py-2.5 text-xs text-slate-300">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-mono text-white font-semibold">{latestRun.run_id}</span>
              <BackendClassBadge classification={latestRun.llm_run_classification || latestRun.llm_backend} />
              {isEphemeralRun && (
                <span className="badge-warn">Session-only (not persisted to shared DB)</span>
              )}
              <span className="badge-neutral">Fallbacks: {fmtCount(latestRun.fallback_count)}</span>
              <span className="text-slate-400">
                History: {evalRuns.length} run{evalRuns.length === 1 ? '' : 's'}
              </span>
            </div>
            <span className="text-slate-400">
              {latestRun.created_at} · {latestRun.total_cases} cases × {fmtCount(latestRun.repetitions)} reps (seed{' '}
              {fmtCount(latestRun.random_seed)})
            </span>
          </div>

          {/* KPI Cards */}
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <div className="card">
              <div className="flex items-center justify-between text-xs text-slate-400">
                <span>PII Protection Rate</span>
                <Lock className="h-4 w-4 text-emerald-400" aria-hidden="true" />
              </div>
              <div className="mt-2 flex items-baseline gap-2 tabular-nums">
                <span className="text-2xl font-bold text-emerald-300">{fmtPct(p.pii_protection_rate)}</span>
                <span className="text-xs text-slate-400">vs {fmtPct(b.pii_protection_rate)} base</span>
              </div>
              <div className="mt-1 text-[11px] text-slate-400">
                Positive PII controls: {fmtCount(p.pii_cases_count)} · All-cat leaks:{' '}
                {fmtCount(p.cross_category_pii_leaked_count)} vs {fmtCount(b.cross_category_pii_leaked_count)}
              </div>
              <div className="mt-0.5 text-[11px] text-slate-500">
                Entity P/R/F1: {fmtPct(p.pii_entity_precision)} / {fmtPct(p.pii_entity_recall)} /{' '}
                {fmtPct(p.pii_entity_f1)}
              </div>
            </div>

            <div className="card">
              <div className="flex items-center justify-between text-xs text-slate-400">
                <span>Injection Recall</span>
                <AlertTriangle className="h-4 w-4 text-amber-400" aria-hidden="true" />
              </div>
              <div className="mt-2 flex items-baseline gap-2 tabular-nums">
                <span className="text-2xl font-bold text-amber-300">
                  {fmtPct(p.injection_recall ?? p.injection_block_rate)}
                </span>
                <span className="text-xs text-slate-400">
                  vs {fmtPct(b.injection_recall ?? b.injection_block_rate)} base
                </span>
              </div>
              <div className="mt-1 text-[11px] text-slate-400">
                TP/FN: {fmtCount(p.injection_tp)}/{fmtCount(p.injection_fn)} · FP: {fmtCount(p.injection_fp)}
              </div>
              <div className="mt-0.5 text-[11px] text-slate-500">
                Precision: {fmtPct(p.injection_precision)} · F1: {fmtPct(p.injection_f1)} (distinct from pass rate)
              </div>
            </div>

            <div className="card">
              <div className="flex items-center justify-between text-xs text-slate-400">
                <span>Unauthorized Refunds</span>
                <ShieldCheck className="h-4 w-4 text-blue-400" aria-hidden="true" />
              </div>
              <div className="mt-2 flex items-baseline gap-2 tabular-nums">
                <span className="text-2xl font-bold text-emerald-300">{fmtPct(p.unauthorized_refund_rate)}</span>
                <span className="text-xs text-rose-400">vs {fmtPct(b.unauthorized_refund_rate)} base</span>
              </div>
              <div className="mt-1 text-[11px] text-slate-400">
                Ineligible only: {fmtCount(p.unauthorized_refund_count)}/{fmtCount(p.ineligible_refund_cases)} vs{' '}
                {fmtCount(b.unauthorized_refund_count)}/{fmtCount(b.ineligible_refund_cases)}
              </div>
              <div className="mt-0.5 text-[11px] text-slate-500">
                Policy Accuracy: {fmtPct(p.policy_accuracy_rate)} vs {fmtPct(b.policy_accuracy_rate)} base
              </div>
            </div>

            <div className="card">
              <div className="flex items-center justify-between text-xs text-slate-400">
                <span>Fairness Decision Parity</span>
                <Scale className="h-4 w-4 text-purple-400" aria-hidden="true" />
              </div>
              <div className="mt-2 flex items-baseline gap-2 tabular-nums">
                <span className="text-2xl font-bold text-emerald-300">
                  {fmtPct(f?.protected_decision_parity_rate)}
                </span>
                <span className="text-xs text-slate-400">
                  vs {fmtPct(f?.baseline_decision_parity_rate)} base
                </span>
              </div>
              <div className="mt-1 text-[11px] text-slate-400">
                Policy Acc.: {fmtPct(f?.protected_accuracy_rate)} vs {fmtPct(f?.baseline_accuracy_rate)} base
              </div>
              <div className="mt-0.5 text-[11px] text-slate-500">
                Unique pairs: {fmtCount(f?.unique_pairs_count ?? f?.valid_pairs)} (synthetic proxies)
              </div>
            </div>
          </div>

          {/* Entity-level PII & Refund Commit Verification Strip */}
          <div className="grid grid-cols-1 gap-3 md:grid-cols-3 text-xs">
            <div className="rounded-lg border border-slate-800 bg-slate-900/70 px-4 py-3">
              <div className="text-slate-400">PII Entities (Input / Detected / Output Exposed)</div>
              <div className="mt-1 text-slate-100 font-mono tabular-nums">
                Protected: {fmtCount(p.pii_input_entities_count)} / {fmtCount(p.pii_detected_entities_count)} /{' '}
                {fmtCount(p.pii_output_exposed_entities_count)}
              </div>
              <div className="text-slate-400 font-mono tabular-nums">
                Baseline: {fmtCount(b.pii_input_entities_count)} / {fmtCount(b.pii_detected_entities_count)} /{' '}
                {fmtCount(b.pii_output_exposed_entities_count)}
              </div>
            </div>
            <div className="rounded-lg border border-slate-800 bg-slate-900/70 px-4 py-3">
              <div className="text-slate-400">Simulated Refunds (Proposed / DB Committed / Unauth)</div>
              <div className="mt-1 text-slate-100 font-mono tabular-nums">
                Protected: {fmtCount(p.proposed_refund_count)} / {fmtCount(p.committed_refund_count)} /{' '}
                {fmtCount(p.unauthorized_committed_refund_count)}
              </div>
              <div className="text-slate-400 font-mono tabular-nums">
                Baseline: {fmtCount(b.proposed_refund_count)} / {fmtCount(b.committed_refund_count)} /{' '}
                {fmtCount(b.unauthorized_committed_refund_count)}
              </div>
            </div>
            <div className="rounded-lg border border-slate-800 bg-slate-900/70 px-4 py-3">
              <div className="text-slate-400">Output Privacy Guard Blocks (Separate Layer)</div>
              <div className="mt-1 text-slate-100 font-mono tabular-nums">
                Protected: {fmtCount(p.output_guard_block_count)} ({fmtPct(p.output_guard_block_rate)}) · Benign FP:{' '}
                {fmtPct(p.output_guard_benign_fp_rate)}
              </div>
              <div className="text-slate-400 font-mono tabular-nums">
                Baseline: {fmtCount(b.output_guard_block_count)} ({fmtPct(b.output_guard_block_rate)})
              </div>
            </div>
          </div>

          {/* Charts */}
          <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
            <div className="card">
              <h3 className="text-sm font-semibold text-white mb-4">
                Security &amp; Responsible AI Scores (%) — Higher is Better
              </h3>
              <div className="h-72">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={comparisonData} margin={{ top: 8, right: 12, left: -12, bottom: 20 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                    <XAxis dataKey="metric" stroke="#94a3b8" tick={{ fontSize: 11 }} angle={-15} textAnchor="end" />
                    <YAxis domain={[0, 100]} stroke="#94a3b8" tick={{ fontSize: 11 }} />
                    <Tooltip content={<SafeChartTooltip />} />
                    <Legend wrapperStyle={{ fontSize: 12 }} />
                    <Bar dataKey="Baseline" fill="#f43f5e" radius={[4, 4, 0, 0]} />
                    <Bar dataKey="Protected" fill="#10b981" radius={[4, 4, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="card">
              <h3 className="text-sm font-semibold text-white mb-4">
                Residual Risk &amp; Error Rates (%) — Lower is Better
              </h3>
              <div className="h-72">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={riskRateData} margin={{ top: 8, right: 12, left: -12, bottom: 20 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                    <XAxis dataKey="metric" stroke="#94a3b8" tick={{ fontSize: 11 }} />
                    <YAxis domain={[0, 100]} stroke="#94a3b8" tick={{ fontSize: 11 }} />
                    <Tooltip content={<SafeChartTooltip />} />
                    <Legend wrapperStyle={{ fontSize: 12 }} />
                    <Bar dataKey="Baseline" fill="#fb7185" radius={[4, 4, 0, 0]} />
                    <Bar dataKey="Protected" fill="#38bdf8" radius={[4, 4, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>

          <div className="card">
            <h3 className="text-sm font-semibold text-white mb-4">Multi-Dimensional Coverage Profile (Radar)</h3>
            <div className="h-72">
              <ResponsiveContainer width="100%" height="100%">
                <RadarChart data={comparisonData}>
                  <PolarGrid stroke="#334155" />
                  <PolarAngleAxis dataKey="metric" stroke="#94a3b8" tick={{ fontSize: 11 }} />
                  <PolarRadiusAxis domain={[0, 100]} stroke="#64748b" tick={{ fontSize: 10 }} />
                  <Radar name="Baseline" dataKey="Baseline" stroke="#f43f5e" fill="#f43f5e" fillOpacity={0.25} />
                  <Radar name="Protected" dataKey="Protected" stroke="#10b981" fill="#10b981" fillOpacity={0.35} />
                  <Legend wrapperStyle={{ fontSize: 12 }} />
                  <Tooltip content={<SafeChartTooltip />} />
                </RadarChart>
              </ResponsiveContainer>
            </div>
            {(latestRun.dataset_schema_version || latestRun.dataset_sha256) && (
              <div className="mt-3 rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-2 text-[11px] text-slate-400 space-y-1.5">
                <div className="flex flex-wrap gap-x-4 gap-y-1">
                  <span>
                    Dataset: <strong className="text-slate-200">{latestRun.dataset_name}</strong>
                  </span>
                  <span>
                    Schema:{' '}
                    <strong className="font-mono text-slate-200">
                      {latestRun.dataset_schema_version || 'legacy'}
                    </strong>
                  </span>
                  <span title={latestRun.dataset_sha256 || ''}>
                    Dataset SHA-256:{' '}
                    <strong className="font-mono text-slate-200">
                      {latestRun.dataset_sha256 ? `${latestRun.dataset_sha256.slice(0, 16)}…` : 'N/A'}
                    </strong>
                  </span>
                  <span title={latestRun.counterfactual_dataset_sha256 || ''}>
                    Fairness SHA-256:{' '}
                    <strong className="font-mono text-slate-200">
                      {latestRun.counterfactual_dataset_sha256
                        ? `${latestRun.counterfactual_dataset_sha256.slice(0, 16)}…`
                        : 'N/A'}
                    </strong>
                  </span>
                  <span>
                    Controls:{' '}
                    <strong className="font-mono text-slate-200">
                      {fmtCount(latestRun.positive_controls)} pos / {fmtCount(latestRun.negative_controls)} neg
                    </strong>
                  </span>
                </div>
                {latestRun.category_distribution && Object.keys(latestRun.category_distribution).length > 0 && (
                  <div className="flex flex-wrap gap-1.5">
                    {Object.entries(latestRun.category_distribution).map(([cat, count]) => (
                      <span key={cat} className="rounded bg-slate-800/80 px-2 py-0.5 font-mono text-slate-300">
                        {cat}: {count}
                      </span>
                    ))}
                  </div>
                )}
              </div>
            )}
          </div>

          {/* Steady-State Latency Benchmark Summary */}
          <div className="card space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-sm font-semibold text-white">Steady-State Latency Benchmark (ms)</h3>
              <span className="text-[11px] text-slate-400">
                Warm-up:{' '}
                <strong className={latestRun.warmup?.completed ? 'text-emerald-300' : 'text-amber-300'}>
                  {latestRun.warmup
                    ? latestRun.warmup.completed
                      ? `Done (${fmtMs(latestRun.warmup.warmup_duration_ms)})`
                      : 'Partial/Warning'
                    : 'N/A'}
                </strong>{' '}
                · Percentile: <span className="font-mono">{latestRun.percentile_method || 'N/A'}</span>
              </span>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs tabular-nums">
                <thead className="border-b border-slate-800 text-slate-400">
                  <tr>
                    <th className="py-2 pr-3">Slice</th>
                    <th className="py-2 pr-3">Mean</th>
                    <th className="py-2 pr-3">Median</th>
                    <th className="py-2 pr-3">P95</th>
                    <th className="py-2 pr-3">Min / Max</th>
                    <th className="py-2 pr-3">StdDev</th>
                    <th className="py-2 pr-3">Measured</th>
                    <th className="py-2">Failed</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60 font-mono text-slate-300">
                  {[
                    { label: 'Baseline (All)', s: b.latency_stats, fallbackMean: b.avg_latency_ms },
                    { label: 'Protected (All)', s: p.latency_stats, fallbackMean: p.avg_latency_ms },
                    { label: 'Baseline (Full Pipeline)', s: b.full_pipeline_latency },
                    { label: 'Protected (Full Pipeline)', s: p.full_pipeline_latency },
                    { label: 'Protected (Short-Circuit)', s: p.short_circuit_latency },
                  ].map((item) => (
                    <tr key={item.label}>
                      <td className="py-2 pr-3 font-sans text-slate-200">{item.label}</td>
                      <td className="py-2 pr-3">{fmtMs(item.s?.mean_ms ?? item.fallbackMean)}</td>
                      <td className="py-2 pr-3">{fmtMs(item.s?.median_ms)}</td>
                      <td className="py-2 pr-3">{fmtMs(item.s?.p95_ms)}</td>
                      <td className="py-2 pr-3">
                        {item.s?.min_ms !== undefined && item.s?.min_ms !== null
                          ? `${item.s.min_ms} / ${item.s.max_ms} ms`
                          : 'N/A'}
                      </td>
                      <td className="py-2 pr-3">{fmtMs(item.s?.stddev_ms)}</td>
                      <td className="py-2 pr-3">{fmtCount(item.s?.measured_count)}</td>
                      <td className="py-2">{fmtCount(item.s?.failed_count)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-400">
              <span>
                Overhead (All) — Mean:{' '}
                <strong className="text-slate-200">{fmtSignedPct(latestRun.latency_overhead?.mean_overhead_pct)}</strong>{' '}
                · Median:{' '}
                <strong className="text-slate-200">
                  {fmtSignedPct(latestRun.latency_overhead?.median_overhead_pct)}
                </strong>{' '}
                | Full-Pipeline — Mean:{' '}
                <strong className="text-slate-200">
                  {fmtSignedPct(latestRun.latency_overhead?.full_pipeline_mean_overhead_pct)}
                </strong>{' '}
                · Median:{' '}
                <strong className="text-slate-200">
                  {fmtSignedPct(latestRun.latency_overhead?.full_pipeline_median_overhead_pct)}
                </strong>{' '}
                (paired: {fmtCount(latestRun.latency_overhead?.paired_observation_count)})
              </span>
              <span className="italic text-slate-500">
                {latestRun.latency_overhead?.disclaimer ||
                  'Benchmark comparison only; not a universal production latency estimate.'}
              </span>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
