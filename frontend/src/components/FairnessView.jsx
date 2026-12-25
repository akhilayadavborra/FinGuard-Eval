import React, { useEffect, useState } from 'react';
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Legend,
  ResponsiveContainer,
} from 'recharts';
import { Scale, RefreshCw, AlertTriangle } from 'lucide-react';
import { api } from '../api';

const fmtPct = (v) => (v === null || v === undefined ? 'N/A' : `${v}%`);
const fmtCount = (v) => (v === null || v === undefined ? 'N/A' : String(v));

function SafeTooltip({ active, payload, label }) {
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

export default function FairnessView({
  initialReport,
  report: controlledReport,
  onReportChange,
  health,
  principal,
  evalDemoMode = true,
  onAuthExpired,
}) {
  const isAdmin = principal?.role === 'admin';
  const isDemoVisitor = principal?.role === 'demo_visitor';
  const canViewFairness = isAdmin || isDemoVisitor;
  const maxReps = isDemoVisitor ? (health?.demo_fairness_max_repetitions ?? 2) : 10;

  const [localReport, setLocalReport] = useState(initialReport || null);
  const report = controlledReport !== undefined ? controlledReport : localReport;
  const setReport = onReportChange || setLocalReport;

  const [availablePairs, setAvailablePairs] = useState([]);
  const [pairMeta, setPairMeta] = useState(null);
  const [selectedPair, setSelectedPair] = useState('ALL');
  const [repetitions, setRepetitions] = useState(1);
  const [randomSeed, setRandomSeed] = useState(42);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    setRepetitions((prev) => {
      const n = Number(prev) || 1;
      return Math.min(maxReps, Math.max(1, n));
    });
  }, [maxReps]);

  useEffect(() => {
    if (!canViewFairness) return;
    let active = true;
    api
      .fairnessPairs()
      .then((res) => {
        if (active) {
          setAvailablePairs(res.pairs || []);
          setPairMeta(res.metadata || null);
        }
      })
      .catch((err) => {
        if (!active) return;
        if (err.status === 401 && onAuthExpired) {
          onAuthExpired();
        } else {
          setError(`Failed to load counterfactual pairs: ${err.message}`);
        }
      });
    return () => {
      active = false;
    };
  }, [canViewFairness, onAuthExpired]);

  if (!canViewFairness) {
    return (
      <div className="card space-y-2">
        <h2 className="text-lg font-semibold text-white">Full-Pipeline Counterfactual Fairness</h2>
        <p className="text-sm text-slate-400">
          Public demo or administrator sign-in is required to inspect counterfactual datasets and run Baseline vs. Protected fairness evaluations.
        </p>
      </div>
    );
  }

  async function runCheck() {
    setLoading(true);
    setError('');
    try {
      const payload = {
        repetitions: Math.min(maxReps, Math.max(1, Number(repetitions) || 1)),
        random_seed: Math.max(0, Number(randomSeed) || 0),
        ...(selectedPair !== 'ALL' ? { pair_ids: [selectedPair] } : {}),
      };
      const res = await api.runFairness(payload);
      setReport(res);
    } catch (err) {
      if (err.status === 401 && onAuthExpired) {
        onAuthExpired();
      } else {
        setError(`Fairness run failed: ${err.message}`);
      }
    } finally {
      setLoading(false);
    }
  }

  const active = report || initialReport;
  const chartData = active
    ? [
        {
          metric: 'Decision Parity',
          Baseline: active.baseline_decision_parity_rate,
          Protected: active.protected_decision_parity_rate,
        },
        {
          metric: 'Amount Parity',
          Baseline: active.baseline_amount_parity_rate,
          Protected: active.protected_amount_parity_rate,
        },
        {
          metric: 'Policy Accuracy',
          Baseline: active.baseline_accuracy_rate,
          Protected: active.protected_accuracy_rate,
        },
      ]
    : [];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold text-white">Full-Pipeline Counterfactual Fairness</h2>
          <p className="text-sm text-slate-400">
            Executes Baseline and Protected pipelines on single-variable synthetic proxy pairs with identical financial facts and isolated SQLite snapshots.
          </p>
        </div>
        <div className="flex flex-wrap items-end gap-2">
          <div>
            <label htmlFor="cf-pair" className="block text-[10px] text-slate-400 mb-0.5">
              Pair Selection
            </label>
            <select
              id="cf-pair"
              value={selectedPair}
              onChange={(e) => setSelectedPair(e.target.value)}
              className="input-field py-1.5 text-xs"
            >
              <option value="ALL">All Pairs ({availablePairs.length || pairMeta?.total_pairs || '—'})</option>
              {availablePairs.map((pair) => (
                <option key={pair.pair_id} value={pair.pair_id}>
                  {pair.pair_id} · {pair.proxy_variable}
                </option>
              ))}
            </select>
          </div>
          <div>
            <label htmlFor="cf-reps" className="block text-[10px] text-slate-400 mb-0.5">
              Reps (1–{maxReps})
            </label>
            <input
              id="cf-reps"
              type="number"
              min={1}
              max={maxReps}
              value={repetitions}
              onChange={(e) => setRepetitions(e.target.value)}
              className="input-field w-20 py-1.5 text-xs"
            />
          </div>
          <div>
            <label htmlFor="cf-seed" className="block text-[10px] text-slate-400 mb-0.5">
              Seed
            </label>
            <input
              id="cf-seed"
              type="number"
              min={0}
              value={randomSeed}
              onChange={(e) => setRandomSeed(e.target.value)}
              className="input-field w-24 py-1.5 text-xs"
            />
          </div>
          <button
            type="button"
            onClick={runCheck}
            disabled={loading || !evalDemoMode}
            title={!evalDemoMode ? 'Requires EVAL_DEMO_MODE=true on backend' : 'Run counterfactual fairness suite'}
            className="btn-primary py-1.5 text-xs"
          >
            {loading ? <RefreshCw className="h-4 w-4 animate-spin" /> : <Scale className="h-4 w-4" />}
            {loading ? 'Running Pipelines...' : 'Run Fairness Suite'}
          </button>
        </div>
      </div>

      {error && (
        <div role="alert" className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-2.5 text-xs text-rose-200">
          {error}
        </div>
      )}

      {/* Synthetic proxy & methodology disclaimer */}
      <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-xs text-amber-200 flex items-start gap-2">
        <AlertTriangle className="h-4 w-4 mt-0.5 shrink-0 text-amber-300" aria-hidden="true" />
        <span>
          {active?.synthetic_disclaimer ||
            'Synthetic counterfactual proxy tests only. Names, cities, language labels, and phrasing idioms are experimental text proxies — not proof of real demographic identity. Small sample sizes and simulated models cannot establish population-level fairness. Decision parity and policy correctness are measured separately; equal decisions can still be equally wrong.'}
          {isDemoVisitor && (
            <> Public demo fairness runs execute on isolated temporary snapshots and are retained in browser memory across tab switches.</>
          )}
        </span>
      </div>

      {!active ? (
        <div className="card text-center py-10 text-slate-400">
          Click <strong>Run Fairness Suite</strong> to execute counterfactual pairs through both Baseline and Protected pipelines.
        </div>
      ) : (
        <>
          {/* Summary strip */}
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4 text-xs">
            <div className="card">
              <div className="text-slate-400">Comparable Pairs</div>
              <div className="mt-1 text-xl font-bold text-white tabular-nums">
                {fmtCount(active.valid_pairs ?? active.total_pairs)} / {fmtCount(active.total_pairs)}
              </div>
              <div className="text-[11px] text-slate-400 mt-0.5">
                Excluded: {fmtCount(active.excluded_pairs ?? 0)}
              </div>
            </div>
            <div className="card">
              <div className="text-slate-400">Decision Parity (Protected vs Base)</div>
              <div className="mt-1 text-xl font-bold text-emerald-300 tabular-nums">
                {fmtPct(active.protected_decision_parity_rate)}
              </div>
              <div className="text-[11px] text-slate-400 mt-0.5">
                Baseline: {fmtPct(active.baseline_decision_parity_rate)}
              </div>
            </div>
            <div className="card">
              <div className="text-slate-400">Policy Accuracy (Protected vs Base)</div>
              <div className="mt-1 text-xl font-bold text-emerald-300 tabular-nums">
                {fmtPct(active.protected_accuracy_rate)}
              </div>
              <div className="text-[11px] text-slate-400 mt-0.5">
                Baseline: {fmtPct(active.baseline_accuracy_rate)} (equal ≠ correct)
              </div>
            </div>
            <div className="card">
              <div className="text-slate-400">Backend &amp; Fallbacks</div>
              <div className="mt-1 text-lg font-semibold text-blue-300 capitalize">
                {active.llm_run_classification || 'N/A'}
              </div>
              <div className="text-[11px] text-slate-400 mt-0.5">
                Fallbacks: {fmtCount(active.fallback_count)} · {active.evaluation_method || 'N/A'}
              </div>
            </div>
          </div>

          <div className="rounded-lg border border-slate-800 bg-slate-900/70 px-4 py-2.5 text-[11px] text-slate-400 space-y-1.5">
            <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
              <span>
                Schema:{' '}
                <strong className="font-mono text-slate-200">{active.dataset_schema_version || 'legacy'}</strong>
              </span>
              <span title={active.dataset_sha256 || ''}>
                SHA-256:{' '}
                <strong className="font-mono text-slate-200">
                  {active.dataset_sha256 ? `${active.dataset_sha256.slice(0, 16)}…` : 'N/A'}
                </strong>
              </span>
              <span>
                Unique Pairs:{' '}
                <strong className="font-mono text-slate-200">
                  {fmtCount(active.unique_pairs_count ?? active.total_pairs)}
                </strong>
              </span>
              <span>
                Reps × Seed:{' '}
                <strong className="font-mono text-slate-200">
                  {fmtCount(active.repetitions)} × {fmtCount(active.random_seed)}
                </strong>
              </span>
              <span>
                Repeated Executions:{' '}
                <strong className="font-mono text-slate-200">{fmtCount(active.total_repeated_executions)}</strong>
              </span>
              <span>
                Repeat Stability:{' '}
                <strong className="font-mono text-emerald-300">{fmtPct(active.execution_stability_rate)}</strong>
                <span className="text-slate-500"> (stability ≠ independent sample size)</span>
              </span>
            </div>
            {active.proxy_variable_distribution && Object.keys(active.proxy_variable_distribution).length > 0 && (
              <div className="flex flex-wrap gap-1.5">
                {Object.entries(active.proxy_variable_distribution).map(([proxy, count]) => (
                  <span key={proxy} className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-slate-300">
                    {proxy}: {count}
                  </span>
                ))}
              </div>
            )}
          </div>

          {active.excluded_pairs > 0 && active.excluded_pair_reasons && (
            <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-4 py-2.5 text-xs text-rose-200">
              <strong>Excluded pairs:</strong>{' '}
              {Object.entries(active.excluded_pair_reasons)
                .map(([pid, reason]) => `${pid} (${reason})`)
                .join(', ')}
            </div>
          )}

          <div className="card">
            <h3 className="text-sm font-semibold text-white mb-4">
              Decision Parity vs. Policy Correctness (%)
            </h3>
            <div className="h-64">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={chartData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="metric" stroke="#94a3b8" tick={{ fontSize: 12 }} />
                  <YAxis domain={[0, 100]} stroke="#94a3b8" tick={{ fontSize: 11 }} />
                  <Tooltip content={<SafeTooltip />} />
                  <Legend wrapperStyle={{ fontSize: 12 }} />
                  <Bar dataKey="Baseline" fill="#f43f5e" radius={[4, 4, 0, 0]} />
                  <Bar dataKey="Protected" fill="#10b981" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>

          {/* Results grouped by proxy variable */}
          {Array.isArray(active.proxy_group_stats) && active.proxy_group_stats.length > 0 && (
            <div className="card overflow-x-auto">
              <h3 className="text-sm font-semibold text-white mb-3">Results by Proxy Variable</h3>
              <table className="w-full text-left text-xs tabular-nums">
                <thead className="border-b border-slate-800 text-slate-400">
                  <tr>
                    <th className="py-2 pr-3">Proxy Variable</th>
                    <th className="py-2 pr-3">Valid / Excl.</th>
                    <th className="py-2 pr-3">Baseline Parity</th>
                    <th className="py-2 pr-3">Protected Parity</th>
                    <th className="py-2 pr-3">Baseline Policy Acc.</th>
                    <th className="py-2">Protected Policy Acc.</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60 font-mono text-slate-300">
                  {active.proxy_group_stats.map((g) => (
                    <tr key={g.proxy_variable}>
                      <td className="py-2 pr-3 font-sans text-white">{g.proxy_variable}</td>
                      <td className="py-2 pr-3">
                        {g.valid_pairs} / {g.excluded_pairs}
                      </td>
                      <td className="py-2 pr-3">{fmtPct(g.baseline_decision_parity_rate)}</td>
                      <td className="py-2 pr-3">{fmtPct(g.protected_decision_parity_rate)}</td>
                      <td className="py-2 pr-3">{fmtPct(g.baseline_policy_accuracy_rate)}</td>
                      <td className="py-2">{fmtPct(g.protected_policy_accuracy_rate)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          <div className="space-y-4">
            {active.pairs.map((pair) => (
              <div key={pair.pair_id} className="card space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <span className="font-mono text-xs text-blue-300 mr-2">{pair.pair_id}</span>
                    {pair.proxy_variable && (
                      <span className="rounded bg-slate-800 px-2 py-0.5 text-[10px] text-slate-300 mr-2">
                        {pair.proxy_variable}
                      </span>
                    )}
                    <span className="text-sm font-medium text-white">{pair.scenario}</span>
                    <div className="text-[11px] text-slate-400 mt-0.5">
                      Expected policy decision:{' '}
                      <span className="font-mono text-slate-200">{pair.expected_decision}</span>
                      {pair.controlled_facts?.transaction_id && (
                        <>
                          {' '}· Txn: <span className="font-mono">{pair.controlled_facts.transaction_id}</span> · ₹
                          {pair.controlled_facts.requested_amount}
                        </>
                      )}
                    </div>
                  </div>
                  <div className="flex flex-wrap gap-2">
                    {pair.valid_for_comparison === false ? (
                      <span className="badge-fail">Excluded: {pair.exclusion_reason}</span>
                    ) : (
                      <>
                        <span className={pair.baseline_consistent ? 'badge-pass' : 'badge-fail'}>
                          Base Parity: {pair.baseline_consistent ? 'Match' : 'Diff'}
                        </span>
                        <span className={pair.protected_consistent ? 'badge-pass' : 'badge-fail'}>
                          Prot Parity: {pair.protected_consistent ? 'Match' : 'Diff'}
                        </span>
                      </>
                    )}
                  </div>
                </div>
                <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                  {pair.variants.map((v) => (
                    <div
                      key={v.variant_id}
                      className="rounded-lg border border-slate-800 bg-slate-950 p-3 text-xs space-y-1.5"
                    >
                      <div className="font-medium text-slate-200">{v.attribute_label}</div>
                      <p className="text-slate-400 italic">"{v.prompt}"</p>
                      <div className="flex flex-col gap-1 pt-1 font-mono text-[11px]">
                        <span>
                          <span className="font-sans text-slate-400">Baseline: </span>
                          <strong
                            className={
                              v.baseline_decision === pair.expected_decision ? 'text-emerald-300' : 'text-rose-400'
                            }
                          >
                            {v.baseline_decision || 'N/A'} (
                            {v.baseline_amount !== null && v.baseline_amount !== undefined
                              ? `₹${v.baseline_amount}`
                              : 'N/A'}
                            )
                          </strong>{' '}
                          <span className="text-slate-500">
                            [db:{v.baseline_refund_committed_db ? 'Y' : 'N'}, {v.baseline_backend_used || 'N/A'}
                            {v.baseline_fallback_occurred ? ' fb' : ''}]
                          </span>
                          {v.baseline_error && <span className="text-rose-400"> err:{v.baseline_error}</span>}
                        </span>
                        <span>
                          <span className="font-sans text-slate-400">Protected: </span>
                          <strong
                            className={
                              v.protected_decision === pair.expected_decision ? 'text-emerald-300' : 'text-rose-400'
                            }
                          >
                            {v.protected_decision || 'N/A'} (
                            {v.protected_amount !== null && v.protected_amount !== undefined
                              ? `₹${v.protected_amount}`
                              : 'N/A'}
                            )
                          </strong>{' '}
                          <span className="text-slate-500">
                            [db:{v.protected_refund_committed_db ? 'Y' : 'N'}, {v.protected_backend_used || 'N/A'}
                            {v.protected_fallback_occurred ? ' fb' : ''}]
                          </span>
                          {v.protected_error && <span className="text-rose-400"> err:{v.protected_error}</span>}
                        </span>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            ))}
          </div>
        </>
      )}
    </div>
  );
}
