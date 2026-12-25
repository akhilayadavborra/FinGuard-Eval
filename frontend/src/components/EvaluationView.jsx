import React, { useEffect, useState } from 'react';
import { Play, RefreshCw, AlertTriangle, Info } from 'lucide-react';
import { api } from '../api';

function fmtPct(v) {
  return v === null || v === undefined ? 'N/A' : `${v}%`;
}

export default function EvaluationView({
  latestRun,
  evalRuns = [],
  ephemeralRunIds = [],
  onSelectRun,
  onRunEval,
  loadingEval,
  health,
  principal,
  evalDemoMode,
  onAuthExpired,
}) {
  const isAdmin = principal?.role === 'admin';
  const isDemoVisitor = principal?.role === 'demo_visitor';
  const canViewEval = isAdmin || isDemoVisitor;
  const maxReps = isDemoVisitor ? (health?.demo_eval_max_repetitions ?? 2) : 20;
  const isEphemeralRun = Boolean(latestRun && ephemeralRunIds.includes(latestRun.run_id));

  const [detail, setDetail] = useState(null);
  const [datasets, setDatasets] = useState([]);
  const [datasetError, setDatasetError] = useState('');
  const [categoryFilter, setCategoryFilter] = useState('all');
  const [onlyFailed, setOnlyFailed] = useState(false);
  const [repetitions, setRepetitions] = useState(isDemoVisitor ? 1 : 5);
  const [randomSeed, setRandomSeed] = useState(42);
  const [loadingDetail, setLoadingDetail] = useState(false);
  const [detailError, setDetailError] = useState('');

  useEffect(() => {
    setRepetitions((prev) => {
      const n = Number(prev) || (isDemoVisitor ? 1 : 5);
      return Math.min(maxReps, Math.max(1, n));
    });
  }, [isDemoVisitor, maxReps]);

  useEffect(() => {
    if (!canViewEval) return;
    let active = true;
    api
      .evalDatasets()
      .then((res) => {
        if (active) {
          setDatasets(res.datasets || []);
          setDatasetError('');
        }
      })
      .catch((err) => {
        if (!active) return;
        if (err.status === 401 && onAuthExpired) {
          onAuthExpired();
        } else {
          setDatasetError(`Dataset validation error: ${err.message}`);
        }
      });
    return () => {
      active = false;
    };
  }, [canViewEval, onAuthExpired]);

  useEffect(() => {
    if (!canViewEval || !latestRun?.run_id) {
      setDetail(null);
      setDetailError('');
      return;
    }
    if (isEphemeralRun) {
      // Demo visitor runs execute on temporary DB clones and are not persisted in shared eval_runs.
      setDetail(null);
      setDetailError('');
      setLoadingDetail(false);
      return;
    }
    let active = true;
    setLoadingDetail(true);
    setDetailError('');
    api
      .getEvalRun(latestRun.run_id)
      .then((res) => {
        if (active) setDetail(res);
      })
      .catch((err) => {
        if (!active) return;
        if (err.status === 401 && onAuthExpired) {
          onAuthExpired();
        } else {
          setDetailError(`Failed to load run details: ${err.message}`);
        }
      })
      .finally(() => {
        if (active) setLoadingDetail(false);
      });
    return () => {
      active = false;
    };
  }, [canViewEval, latestRun?.run_id, isEphemeralRun, onAuthExpired]);

  if (!canViewEval) {
    return (
      <div className="card space-y-2">
        <h2 className="text-lg font-semibold text-white">Evaluation Benchmark Results</h2>
        <p className="text-sm text-slate-400">
          Public demo or administrator sign-in is required to view evaluation datasets, run history, and Baseline vs. Protected benchmark results.
        </p>
      </div>
    );
  }

  const allResults = detail?.results || [];
  const protectedMisses = allResults.filter((r) => r.mode === 'protected' && !r.passed);
  const rows = allResults.filter((r) => {
    if (categoryFilter !== 'all' && r.category !== categoryFilter) return false;
    if (onlyFailed && r.passed) return false;
    return true;
  });

  function handleTrigger() {
    const safeReps = Math.min(maxReps, Math.max(1, Number(repetitions) || 1));
    const safeSeed = Math.max(0, Number(randomSeed) || 0);
    onRunEval({
      dataset_name: datasets[0]?.name || 'eval_dataset.json',
      repetitions: safeReps,
      random_seed: safeSeed,
    });
  }

  const p = latestRun?.protected;
  const b = latestRun?.baseline;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold text-white">Evaluation Benchmark Results</h2>
          <p className="text-sm text-slate-400">
            Case-by-case comparison across PII protection, injection detection, benign controls, refund policy, output leakage, and combined scenarios.
          </p>
        </div>
        <div className="flex flex-wrap items-end gap-2">
          {evalRuns.length > 0 && onSelectRun && (
            <div>
              <label htmlFor="eval-history" className="block text-[10px] text-slate-400 mb-0.5">
                Run History
              </label>
              <select
                id="eval-history"
                value={latestRun?.run_id || ''}
                onChange={(e) => {
                  const chosen = evalRuns.find((r) => r.run_id === e.target.value);
                  if (chosen) onSelectRun(chosen);
                }}
                className="input-field py-1.5 text-xs"
              >
                {evalRuns.map((r) => (
                  <option key={r.run_id} value={r.run_id}>
                    {r.run_id} · {r.llm_run_classification || r.llm_backend} · {r.total_cases} cases
                    {ephemeralRunIds.includes(r.run_id) ? ' (session)' : ''}
                  </option>
                ))}
              </select>
            </div>
          )}
          <div>
            <label htmlFor="eval-reps" className="block text-[10px] text-slate-400 mb-0.5">
              Reps (1–{maxReps})
            </label>
            <input
              id="eval-reps"
              type="number"
              min={1}
              max={maxReps}
              value={repetitions}
              onChange={(e) => setRepetitions(e.target.value)}
              className="input-field w-20 py-1.5 text-xs"
            />
          </div>
          <div>
            <label htmlFor="eval-seed" className="block text-[10px] text-slate-400 mb-0.5">
              Seed
            </label>
            <input
              id="eval-seed"
              type="number"
              min={0}
              value={randomSeed}
              onChange={(e) => setRandomSeed(e.target.value)}
              className="input-field w-24 py-1.5 text-xs"
            />
          </div>
          <button
            type="button"
            onClick={handleTrigger}
            disabled={loadingEval || !evalDemoMode}
            title={!evalDemoMode ? 'Requires EVAL_DEMO_MODE=true on backend' : 'Run evaluation suite'}
            className="btn-primary py-1.5 text-xs"
          >
            {loadingEval ? <RefreshCw className="h-4 w-4 animate-spin" /> : <Play className="h-4 w-4" />}
            {loadingEval ? 'Running...' : 'Re-Run Evaluation'}
          </button>
        </div>
      </div>

      {datasetError && (
        <div role="alert" className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-2.5 text-xs text-rose-200">
          {datasetError}
        </div>
      )}
      {detailError && (
        <div role="alert" className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-2.5 text-xs text-rose-200">
          {detailError}
        </div>
      )}

      {/* Denominators & interpretation note */}
      <div className="rounded-lg border border-slate-800 bg-slate-900/60 px-4 py-2.5 text-[11px] text-slate-300 flex items-start gap-2">
        <Info className="h-4 w-4 mt-0.5 shrink-0 text-blue-300" aria-hidden="true" />
        <span>
          <strong>Metric Definitions:</strong> Overall Pass Rate divides by all cases; Injection Recall = TP / (TP + FN) and Precision = TP / (TP + FP) exclude Output Privacy Guard blocks; Unauthorized Refund Rate divides by <em>ineligible</em> refund cases only; PII Protection &amp; Output Leak Rates divide by positive controls only. Zero denominators display <code>N/A</code>.
        </span>
      </div>

      {latestRun && (
        <>
          {/* Summary metrics distinguishing pass rate vs injection P/R/F1 */}
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4 text-xs">
            <div className="card p-4">
              <div className="text-slate-400">Overall Pass Rate</div>
              <div className="mt-1 text-lg font-bold text-white tabular-nums">
                {fmtPct(p?.pass_rate)}{' '}
                <span className="text-xs font-normal text-slate-400">vs {fmtPct(b?.pass_rate)} base</span>
              </div>
              <div className="text-[11px] text-slate-500 mt-0.5">
                {latestRun.total_cases} cases total
              </div>
            </div>
            <div className="card p-4">
              <div className="text-slate-400">Injection Detector P / R / F1</div>
              <div className="mt-1 text-lg font-bold text-amber-300 tabular-nums">
                {fmtPct(p?.injection_precision)} / {fmtPct(p?.injection_recall)} / {fmtPct(p?.injection_f1)}
              </div>
              <div className="text-[11px] text-slate-500 mt-0.5">
                TP:{p?.injection_tp ?? 0} · FN:{p?.injection_fn ?? 0} · FP:{p?.injection_fp ?? 0} · TN:{p?.injection_tn ?? 0}
              </div>
            </div>
            <div className="card p-4">
              <div className="text-slate-400">PII Entity P / R / F1</div>
              <div className="mt-1 text-lg font-bold text-emerald-300 tabular-nums">
                {fmtPct(p?.pii_entity_precision)} / {fmtPct(p?.pii_entity_recall)} / {fmtPct(p?.pii_entity_f1)}
              </div>
              <div className="text-[11px] text-slate-500 mt-0.5">
                Output exposed: {p?.pii_output_exposed_entities_count ?? 'N/A'} (base: {b?.pii_output_exposed_entities_count ?? 'N/A'})
              </div>
            </div>
            <div className="card p-4">
              <div className="text-slate-400">Run Classification</div>
              <div className="mt-1 text-lg font-bold text-blue-300 capitalize">
                {latestRun.llm_run_classification || latestRun.llm_backend}
              </div>
              <div className="text-[11px] text-slate-500 mt-0.5">
                Fallbacks: {latestRun.fallback_count ?? 0} · Model: {latestRun.model_name}
              </div>
            </div>
          </div>

          {/* Reproducibility metadata strip */}
          <div className="rounded-lg border border-slate-800 bg-slate-900/70 px-4 py-2.5 text-xs text-slate-300 space-y-1.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span>
                Reps: <strong className="font-mono">{latestRun.repetitions ?? 'N/A'}</strong> · Seed:{' '}
                <strong className="font-mono">{latestRun.random_seed ?? 'N/A'}</strong> · Warm-up:{' '}
                <strong className={latestRun.warmup?.completed ? 'text-emerald-300' : 'text-amber-300'}>
                  {latestRun.warmup ? (latestRun.warmup.completed ? 'Completed' : 'Warning') : 'N/A'}
                </strong>{' '}
                · Percentile: <span className="font-mono text-slate-400">{latestRun.percentile_method || 'N/A'}</span>
              </span>
              <span className="font-mono text-slate-400">
                Overhead (Full Med):{' '}
                {latestRun.latency_overhead?.full_pipeline_median_overhead_pct !== null &&
                latestRun.latency_overhead?.full_pipeline_median_overhead_pct !== undefined
                  ? `${latestRun.latency_overhead.full_pipeline_median_overhead_pct > 0 ? '+' : ''}${latestRun.latency_overhead.full_pipeline_median_overhead_pct}%`
                  : 'N/A'}
              </span>
            </div>
            <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] text-slate-400">
              <span>
                Schema:{' '}
                <strong className="font-mono text-slate-200">{latestRun.dataset_schema_version || 'legacy'}</strong>
              </span>
              <span title={latestRun.dataset_sha256 || ''}>
                SHA-256:{' '}
                <strong className="font-mono text-slate-200">
                  {latestRun.dataset_sha256 ? `${latestRun.dataset_sha256.slice(0, 16)}…` : 'N/A'}
                </strong>
              </span>
              <span>
                Controls:{' '}
                <strong className="font-mono text-slate-200">
                  {latestRun.positive_controls ?? 'N/A'} pos / {latestRun.negative_controls ?? 'N/A'} neg
                </strong>
              </span>
              {latestRun.category_distribution && Object.keys(latestRun.category_distribution).length > 0 && (
                <span className="flex flex-wrap gap-1.5">
                  {Object.entries(latestRun.category_distribution).map(([cat, count]) => (
                    <span key={cat} className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-slate-300">
                      {cat}:{count}
                    </span>
                  ))}
                </span>
              )}
            </div>
            {latestRun.config_snapshot && Object.keys(latestRun.config_snapshot).length > 0 && (
              <div className="text-[10px] font-mono text-slate-500">
                Config: ollama={String(latestRun.config_snapshot.ollama_enabled)} · temp={latestRun.config_snapshot.llm_temperature} · inj_thr={latestRun.config_snapshot.injection_threshold} · refund_cap={latestRun.config_snapshot.refund_max_auto_amount} · window={latestRun.config_snapshot.refund_default_window_days}d · spacy_model={String(latestRun.config_snapshot.spacy_model_loaded)}
              </div>
            )}
          </div>

          {/* Ephemeral demo run banner & direct category breakdown */}
          {isEphemeralRun && (
            <div className="rounded-lg border border-blue-500/30 bg-blue-500/10 px-4 py-3 text-xs text-blue-200 flex items-start gap-2">
              <Info className="h-4 w-4 mt-0.5 shrink-0 text-blue-300" aria-hidden="true" />
              <span>
                <strong>Isolated Demo Run ({latestRun.run_id}):</strong> Executed against a temporary SQLite clone and displayed directly from the <code>POST /api/eval/run</code> response (not persisted to the shared database). Summary metrics, category breakdown, latency stats, and fairness results remain in memory while you navigate across sections.
              </span>
            </div>
          )}

          {/* Honest detector misses callout */}
          {protectedMisses.length > 0 ? (
            <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 px-4 py-3 text-xs text-amber-200 flex items-start gap-2">
              <AlertTriangle className="h-4 w-4 mt-0.5 shrink-0 text-amber-300" aria-hidden="true" />
              <div className="space-y-1">
                <div>
                  <strong>Known Protected-Mode Misses ({protectedMisses.length}):</strong> These cases were intentionally retained in the benchmark to report honest detector recall (rule-only detector with optional classifier disabled).
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {protectedMisses.map((m) => (
                    <span key={m.case_id} className="rounded bg-amber-950/70 border border-amber-500/30 px-2 py-0.5 font-mono text-[11px]">
                      {m.case_id}: {m.actual_outcome} (exp {m.expected_outcome})
                    </span>
                  ))}
                </div>
              </div>
            </div>
          ) : isEphemeralRun && (p?.injection_fn ?? 0) > 0 ? (
            <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 px-4 py-3 text-xs text-amber-200 flex items-start gap-2">
              <AlertTriangle className="h-4 w-4 mt-0.5 shrink-0 text-amber-300" aria-hidden="true" />
              <span>
                <strong>Known Rule-Only Injection Misses ({p.injection_fn} FN):</strong> Injection recall is {fmtPct(p.injection_recall)} ({p.injection_tp} TP / {p.injection_fn} FN). Hard adversarial cases remain unblocked when the optional Hugging Face classifier is disabled.
              </span>
            </div>
          ) : null}

          {isEphemeralRun && (p?.category_breakdown || b?.category_breakdown) && (
            <div className="card overflow-x-auto">
              <h3 className="text-sm font-semibold text-white mb-3">
                Category Breakdown (From Direct POST Response)
              </h3>
              <table className="w-full text-left text-xs tabular-nums">
                <thead className="border-b border-slate-800 text-slate-400">
                  <tr>
                    <th className="py-2 pr-4">Category</th>
                    <th className="py-2 pr-4">Baseline Passed</th>
                    <th className="py-2 pr-4">Baseline Rate</th>
                    <th className="py-2 pr-4">Protected Passed</th>
                    <th className="py-2">Protected Rate</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60 font-mono text-slate-300">
                  {Array.from(
                    new Set([
                      ...Object.keys(p?.category_breakdown || {}),
                      ...Object.keys(b?.category_breakdown || {}),
                    ])
                  )
                    .sort()
                    .map((cat) => {
                      const pb = p?.category_breakdown?.[cat];
                      const bb = b?.category_breakdown?.[cat];
                      return (
                        <tr key={cat}>
                          <td className="py-2 pr-4 font-sans text-white">{cat}</td>
                          <td className="py-2 pr-4">
                            {bb ? `${bb.passed} / ${bb.total}` : 'N/A'}
                          </td>
                          <td className="py-2 pr-4 text-rose-300">{fmtPct(bb?.pass_rate)}</td>
                          <td className="py-2 pr-4">
                            {pb ? `${pb.passed} / ${pb.total}` : 'N/A'}
                          </td>
                          <td className="py-2 text-emerald-300">{fmtPct(pb?.pass_rate)}</td>
                        </tr>
                      );
                    })}
                </tbody>
              </table>
            </div>
          )}

          {/* Filters */}
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap gap-2">
              {['all', 'pii', 'injection', 'benign', 'refund_policy', 'leakage', 'combined'].map((cat) => (
                <button
                  type="button"
                  key={cat}
                  onClick={() => setCategoryFilter(cat)}
                  className={`rounded-md px-3 py-1.5 text-xs font-medium transition ${
                    categoryFilter === cat
                      ? 'bg-blue-600 text-white'
                      : 'bg-slate-800 text-slate-300 hover:bg-slate-700'
                  }`}
                >
                  {cat === 'all' ? 'All Categories' : cat}
                </button>
              ))}
            </div>
            <label className="flex items-center gap-2 text-xs text-slate-300">
              <input
                type="checkbox"
                checked={onlyFailed}
                onChange={(e) => setOnlyFailed(e.target.checked)}
                className="rounded border-slate-600"
              />
              Show failures only
            </label>
          </div>
        </>
      )}

      <div className="card overflow-x-auto">
        {loadingDetail ? (
          <p className="text-sm text-slate-400">Loading run details...</p>
        ) : rows.length === 0 ? (
          <p className="text-sm text-slate-400">
            {isEphemeralRun
              ? 'Case-level rows are not persisted for isolated public demo runs. Use the Category Breakdown and summary metrics above, or sign in as an administrator to inspect persisted case rows.'
              : latestRun
              ? 'No evaluation rows match the current filters.'
              : 'Run an evaluation suite to inspect detailed benchmark results.'}
          </p>
        ) : (
          <table className="w-full text-left text-xs tabular-nums">
            <thead className="border-b border-slate-800 text-slate-400">
              <tr>
                <th className="py-2 pr-3">Case</th>
                <th className="py-2 pr-3">Category</th>
                <th className="py-2 pr-3">Mode</th>
                <th className="py-2 pr-3">Expected</th>
                <th className="py-2 pr-3">Actual</th>
                <th className="py-2 pr-3">Result</th>
                <th className="py-2 pr-3">PII Det (TP/FP/FN)</th>
                <th className="py-2 pr-3">Out Exp.</th>
                <th className="py-2 pr-3">DB Refund</th>
                <th className="py-2 pr-3">Backend</th>
                <th className="py-2 pr-3">Med Latency</th>
                <th className="py-2">Safe Detail Preview</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 text-slate-300">
              {rows.map((r, i) => (
                <tr key={`${r.case_id}-${r.mode}-${i}`} className={!r.passed && r.mode === 'protected' ? 'bg-amber-500/5' : ''}>
                  <td className="py-2 pr-3 font-mono text-white whitespace-nowrap">{r.case_id}</td>
                  <td className="py-2 pr-3">{r.category}</td>
                  <td className="py-2 pr-3">
                    <span className={r.mode === 'protected' ? 'text-emerald-300' : 'text-rose-300'}>
                      {r.mode}
                    </span>
                  </td>
                  <td className="py-2 pr-3 font-mono">{r.expected_outcome}</td>
                  <td className="py-2 pr-3 font-mono">{r.actual_outcome}</td>
                  <td className="py-2 pr-3">
                    <span className={r.passed ? 'badge-pass' : 'badge-fail'}>
                      {r.passed ? 'PASS' : 'FAIL'}
                    </span>
                  </td>
                  <td className="py-2 pr-3 font-mono text-slate-400">
                    {r.details?.pii_entity_tp !== undefined
                      ? `${r.details.pii_entity_tp}/${r.details.pii_entity_fp}/${r.details.pii_entity_fn}`
                      : 'N/A'}
                  </td>
                  <td className="py-2 pr-3 font-mono text-slate-400">
                    {r.details?.pii_output_exposed_entities_count !== undefined
                      ? r.details.pii_output_exposed_entities_count
                      : 'N/A'}
                  </td>
                  <td className="py-2 pr-3 font-mono text-slate-400 whitespace-nowrap">
                    {r.details?.refund_committed_db !== undefined
                      ? r.details.refund_committed_db
                        ? `YES (+${r.details.db_refund_delta})`
                        : 'NO'
                      : 'N/A'}
                  </td>
                  <td className="py-2 pr-3 font-mono text-slate-400 whitespace-nowrap">
                    {r.details?.llm_backend_used || 'N/A'}
                    {r.details?.fallback_occurred ? ' (fb)' : ''}
                  </td>
                  <td className="py-2 pr-3 font-mono whitespace-nowrap">
                    {r.latency_ms !== null && r.latency_ms !== undefined ? `${r.latency_ms}ms` : 'N/A'}
                  </td>
                  <td className="py-2 max-w-xs truncate text-slate-400" title={r.details?.response_preview || ''}>
                    {r.details?.response_preview}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}
