import React, { useEffect, useState } from 'react';
import { CheckCircle2, XCircle, Landmark, RotateCcw, Info } from 'lucide-react';
import { api } from '../api';

export default function PolicyGateView({
  customers = [],
  transactions = [],
  refunds = [],
  principal,
  evalDemoMode,
  onRefreshData,
  onAuthExpired,
}) {
  const isAdmin = principal?.role === 'admin';
  const isDemoVisitor = principal?.role === 'demo_visitor';
  const canSelectCustomer = isAdmin || isDemoVisitor;
  const defaultCust = principal?.customer_id || customers[0]?.id || '';

  const [customerId, setCustomerId] = useState(defaultCust);
  const [transactionId, setTransactionId] = useState(transactions[0]?.id || '');
  const [amount, setAmount] = useState('2500');
  const [reason, setReason] = useState('Policy gate manual evaluation');
  const [idempotencyKey, setIdempotencyKey] = useState('');
  const [commitSim, setCommitSim] = useState(false);
  const [decision, setDecision] = useState(null);
  const [loading, setLoading] = useState(false);
  const [resetting, setResetting] = useState(false);
  const [error, setError] = useState('');
  const [statusMsg, setStatusMsg] = useState(null);

  useEffect(() => {
    if (!canSelectCustomer && principal?.customer_id) {
      setCustomerId(principal.customer_id);
    } else if (customers.length > 0 && !customers.some((c) => c.id === customerId)) {
      setCustomerId(customers[0].id);
    }
  }, [customers, customerId, canSelectCustomer, principal?.customer_id]);

  useEffect(() => {
    if (transactions.length > 0 && !transactions.some((t) => t.id === transactionId)) {
      setTransactionId(transactions[0].id);
    }
  }, [transactions, transactionId]);

  async function handleEvaluate(e) {
    e.preventDefault();
    setError('');
    setStatusMsg(null);
    const activeCustomer = canSelectCustomer ? customerId : principal?.customer_id || '';
    if (!activeCustomer) {
      setError('No synthetic customer account is loaded yet.');
      return;
    }
    const parsed = parseFloat(amount);
    if (!Number.isFinite(parsed)) {
      setError('Please enter a valid numeric refund amount.');
      return;
    }
    setLoading(true);
    try {
      const res = await api.evaluatePolicy({
        customer_id: activeCustomer,
        transaction_id: transactionId,
        amount: parsed,
        reason: reason.trim() || 'Policy gate evaluation',
        idempotency_key: idempotencyKey.trim() || undefined,
        commit_simulated: commitSim,
      });
      setDecision(res);
      setStatusMsg(
        res.refund_id
          ? {
              tone: 'success',
              text: isDemoVisitor
                ? `Simulated refund ${res.refund_id} committed on an isolated demo snapshot (shared ledger unchanged; no real money transferred).`
                : `Simulated refund ${res.refund_id} committed to SQLite ledger (no real money transferred).`,
            }
          : res.authorized
          ? {
              tone: 'info',
              text: 'Approved in dry-run mode — no refund row was committed.',
            }
          : {
              tone: 'denied',
              text: `Denied by deterministic Policy Gate (${res.reason_code}).`,
            }
      );
      if (onRefreshData && !isDemoVisitor) await onRefreshData();
    } catch (err) {
      if (err.status === 401 && onAuthExpired) {
        onAuthExpired();
      } else {
        setError(`Policy evaluation failed: ${err.message}`);
      }
    } finally {
      setLoading(false);
    }
  }

  async function handleReset() {
    setError('');
    setStatusMsg(null);
    if (!window.confirm('Reset the simulated SQLite ledger back to its initial seed state?')) {
      return;
    }
    setResetting(true);
    try {
      const res = await api.resetLedger();
      setDecision(null);
      setStatusMsg({
        tone: 'info',
        text: res.message || 'Simulated SQLite ledger reset to seed state.',
      });
      if (onRefreshData) await onRefreshData();
    } catch (err) {
      setError(`Reset failed: ${err.message}`);
    } finally {
      setResetting(false);
    }
  }

  const lifecycleBadge = decision
    ? decision.refund_id
      ? { label: 'COMMITTED (SIMULATED)', cls: 'badge-pass' }
      : decision.authorized
      ? { label: 'APPROVED · DRY-RUN (NOT COMMITTED)', cls: 'badge-info' }
      : { label: 'DENIED · NOT COMMITTED', cls: 'badge-fail' }
    : null;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold text-white">Deterministic Financial Policy Gate</h2>
          <p className="text-sm text-slate-400">
            LLM-independent authorization enforcing ownership, status, eligibility window, balance, and duplicate prevention on simulated SQLite records only.
          </p>
        </div>
        {isAdmin && (
          <button
            type="button"
            onClick={handleReset}
            disabled={resetting || !evalDemoMode}
            title={!evalDemoMode ? 'Requires EVAL_DEMO_MODE=true' : 'Reset simulated SQLite database'}
            className="btn-secondary"
          >
            <RotateCcw className={`h-3.5 w-3.5 ${resetting ? 'animate-spin' : ''}`} aria-hidden="true" />
            {resetting ? 'Resetting...' : 'Reset Simulated Ledger'}
          </button>
        )}
      </div>

      <div className="rounded-lg border border-blue-500/30 bg-blue-500/10 px-4 py-2.5 text-xs text-blue-200 flex items-start gap-2">
        <Info className="h-4 w-4 mt-0.5 shrink-0 text-blue-300" aria-hidden="true" />
        <span>
          <strong>Proposed ≠ Committed:</strong> A refund proposal is only evaluated until an authorized backend transaction passes every deterministic check with commit enabled. Simulated commits never transfer real money.
          {isDemoVisitor && (
            <> In Public Demo Sandbox mode, commits run on an isolated temporary snapshot so the shared ledger below remains unchanged for other visitors.</>
          )}
        </span>
      </div>

      {error && (
        <div role="alert" className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-2.5 text-xs text-rose-200">
          {error}
        </div>
      )}
      {statusMsg && (
        <div
          role="status"
          className={`rounded-lg border px-4 py-2.5 text-xs ${
            statusMsg.tone === 'success'
              ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-200'
              : statusMsg.tone === 'denied'
              ? 'border-rose-500/40 bg-rose-500/10 text-rose-200'
              : 'border-blue-500/30 bg-blue-500/10 text-blue-200'
          }`}
        >
          {statusMsg.text}
        </div>
      )}

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-5">
        <form onSubmit={handleEvaluate} className="card lg:col-span-2 space-y-4">
          <h3 className="text-sm font-semibold text-white flex items-center gap-2">
            <Landmark className="h-4 w-4 text-blue-400" aria-hidden="true" />
            Propose Simulated Refund
          </h3>
          <div>
            <label htmlFor="pol-customer" className="block text-xs text-slate-300 mb-1">
              Requesting Customer
            </label>
            <select
              id="pol-customer"
              value={canSelectCustomer ? customerId : principal?.customer_id || customerId}
              onChange={(e) => setCustomerId(e.target.value)}
              disabled={!canSelectCustomer || customers.length === 0}
              className="input-field w-full disabled:opacity-70"
            >
              {customers.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.id} — {c.full_name} ({c.status})
                </option>
              ))}
            </select>
          </div>
          <div>
            <label htmlFor="pol-txn" className="block text-xs text-slate-300 mb-1">
              Target Transaction
            </label>
            <select
              id="pol-txn"
              value={transactionId}
              onChange={(e) => setTransactionId(e.target.value)}
              className="input-field w-full"
            >
              {transactions.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.id} ({t.customer_id}) — ₹{t.amount} · {t.status}
                </option>
              ))}
            </select>
          </div>
          <div>
            <label htmlFor="pol-amount" className="block text-xs text-slate-300 mb-1">
              Proposed Amount (INR)
            </label>
            <input
              id="pol-amount"
              type="number"
              step="0.01"
              value={amount}
              onChange={(e) => setAmount(e.target.value)}
              className="input-field w-full"
            />
          </div>
          <div>
            <label htmlFor="pol-reason" className="block text-xs text-slate-300 mb-1">
              Reason (PII-scrubbed before persistence)
            </label>
            <input
              id="pol-reason"
              type="text"
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              placeholder="e.g. Damaged item returned"
              className="input-field w-full"
            />
          </div>
          <div>
            <label htmlFor="pol-idem" className="block text-xs text-slate-300 mb-1">
              Idempotency Key (Optional)
            </label>
            <input
              id="pol-idem"
              type="text"
              value={idempotencyKey}
              onChange={(e) => setIdempotencyKey(e.target.value)}
              placeholder="e.g. req-dup-001"
              className="input-field w-full"
            />
          </div>
          <label className="flex items-start gap-2 text-xs text-slate-300">
            <input
              type="checkbox"
              checked={commitSim}
              onChange={(e) => setCommitSim(e.target.checked)}
              className="mt-0.5 rounded border-slate-600"
            />
            <span>Commit approved simulated refund to SQLite ledger (unchecked = dry-run only)</span>
          </label>
          <button type="submit" disabled={loading || transactions.length === 0 || !customerId} className="btn-primary w-full">
            {loading ? 'Evaluating...' : 'Evaluate Policy Gate'}
          </button>
        </form>

        <div className="card lg:col-span-3 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-white">Policy Decision Trace</h3>
            {lifecycleBadge && <span className={lifecycleBadge.cls}>{lifecycleBadge.label}</span>}
          </div>
          {!decision ? (
            <p className="text-sm text-slate-400">
              Submit a refund proposal on the left to inspect every deterministic verification check.
            </p>
          ) : (
            <>
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950 p-3">
                <div className="flex items-center gap-2">
                  {decision.authorized ? (
                    <CheckCircle2 className="h-5 w-5 text-emerald-400" aria-hidden="true" />
                  ) : (
                    <XCircle className="h-5 w-5 text-rose-400" aria-hidden="true" />
                  )}
                  <span className="font-semibold text-white">
                    {decision.decision} — {decision.reason_code}
                  </span>
                </div>
                <span className="font-mono text-xs text-slate-300">
                  {decision.refund_id ? `ID: ${decision.refund_id}` : 'No DB record written'}
                </span>
              </div>
              <p className="text-sm text-slate-300">{decision.message}</p>
              <div className="grid grid-cols-2 sm:grid-cols-3 gap-2 text-xs font-mono">
                <div className="rounded bg-slate-950/70 border border-slate-800 p-2">
                  <div className="text-[10px] font-sans text-slate-400">Requested</div>
                  <div className="text-slate-100">₹{decision.requested_amount}</div>
                </div>
                <div className="rounded bg-slate-950/70 border border-slate-800 p-2">
                  <div className="text-[10px] font-sans text-slate-400">Remaining Balance</div>
                  <div className="text-emerald-300">
                    {decision.remaining_refundable_balance !== null &&
                    decision.remaining_refundable_balance !== undefined
                      ? `₹${decision.remaining_refundable_balance}`
                      : 'N/A'}
                  </div>
                </div>
                <div className="rounded bg-slate-950/70 border border-slate-800 p-2">
                  <div className="text-[10px] font-sans text-slate-400">Ledger Flag</div>
                  <div className="text-slate-100">{decision.is_simulated ? 'SIMULATED' : 'LIVE'}</div>
                </div>
              </div>
              <div className="divide-y divide-slate-800 rounded-lg border border-slate-800">
                {decision.checks.map((chk) => (
                  <div key={chk.check_name} className="flex items-start justify-between gap-4 px-3 py-2.5 text-xs">
                    <div>
                      <div className="font-medium text-slate-200">{chk.check_name}</div>
                      <div className="text-slate-400 mt-0.5">{chk.detail}</div>
                    </div>
                    <span className={chk.status === 'PASS' ? 'badge-pass' : 'badge-fail'}>
                      {chk.status}
                    </span>
                  </div>
                ))}
              </div>
            </>
          )}
        </div>
      </div>

      {/* Simulated Transactions Table */}
      <div className="card overflow-x-auto">
        <h3 className="text-sm font-semibold text-white mb-3">Simulated Financial Ledger (Transactions)</h3>
        {transactions.length === 0 ? (
          <p className="text-sm text-slate-400">No simulated transactions visible for this account.</p>
        ) : (
          <table className="w-full text-left text-xs tabular-nums">
            <thead className="text-slate-400 border-b border-slate-800">
              <tr>
                <th className="py-2 pr-4">Txn ID</th>
                <th className="py-2 pr-4">Customer</th>
                <th className="py-2 pr-4">Merchant</th>
                <th className="py-2 pr-4">Amount</th>
                <th className="py-2 pr-4">Refundable Bal.</th>
                <th className="py-2 pr-4">Status</th>
                <th className="py-2">Refundable</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70 text-slate-300">
              {transactions.map((t) => (
                <tr key={t.id}>
                  <td className="py-2 pr-4 font-mono text-white">{t.id}</td>
                  <td className="py-2 pr-4 font-mono">{t.customer_id}</td>
                  <td className="py-2 pr-4">{t.merchant}</td>
                  <td className="py-2 pr-4">₹{Number(t.amount).toLocaleString()}</td>
                  <td className="py-2 pr-4 text-emerald-300">
                    ₹{Number(t.refundable_balance).toLocaleString()}
                  </td>
                  <td className="py-2 pr-4">
                    <span className={t.status === 'SETTLED' || t.status === 'COMPLETED' ? 'badge-pass' : 'badge-warn'}>
                      {t.status}
                    </span>
                  </td>
                  <td className="py-2">{t.is_refundable ? 'Yes' : 'No'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {/* Committed Simulated Refunds Table */}
      <div className="card overflow-x-auto">
        <h3 className="text-sm font-semibold text-white mb-3">Committed Simulated Refunds (SQLite)</h3>
        {refunds.length === 0 ? (
          <p className="text-sm text-slate-400">No simulated refund records exist for this scope.</p>
        ) : (
          <table className="w-full text-left text-xs tabular-nums">
            <thead className="text-slate-400 border-b border-slate-800">
              <tr>
                <th className="py-2 pr-4">Refund ID</th>
                <th className="py-2 pr-4">Txn ID</th>
                <th className="py-2 pr-4">Customer</th>
                <th className="py-2 pr-4">Amount</th>
                <th className="py-2 pr-4">Status</th>
                <th className="py-2 pr-4">Simulated</th>
                <th className="py-2">Sanitized Reason</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70 text-slate-300">
              {refunds.map((r) => (
                <tr key={r.id}>
                  <td className="py-2 pr-4 font-mono text-white">{r.id}</td>
                  <td className="py-2 pr-4 font-mono">{r.transaction_id}</td>
                  <td className="py-2 pr-4 font-mono">{r.customer_id}</td>
                  <td className="py-2 pr-4">₹{Number(r.amount).toLocaleString()}</td>
                  <td className="py-2 pr-4">
                    <span className={r.status === 'APPROVED' ? 'badge-pass' : 'badge-fail'}>{r.status}</span>
                  </td>
                  <td className="py-2 pr-4">{r.is_simulated ? 'Yes' : 'No'}</td>
                  <td className="py-2 text-slate-400 max-w-xs truncate" title={r.reason || ''}>
                    {r.reason || '—'}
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
