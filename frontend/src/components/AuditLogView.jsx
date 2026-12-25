import React, { useEffect, useState } from 'react';
import { FileLock2, RefreshCw, Search } from 'lucide-react';
import { api } from '../api';

export default function AuditLogView({ principal, onAuthExpired }) {
  const isDemoVisitor = principal?.role === 'demo_visitor';
  const queryLimit = isDemoVisitor ? 50 : 100;
  const [logs, setLogs] = useState([]);
  const [modeFilter, setModeFilter] = useState('');
  const [riskFilter, setRiskFilter] = useState('');
  const [search, setSearch] = useState('');
  const [expandedId, setExpandedId] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  async function fetchLogs() {
    setLoading(true);
    setError('');
    try {
      const res = await api.auditLogs(modeFilter || undefined, queryLimit);
      setLogs(res.logs || []);
    } catch (err) {
      if (err.status === 401 && onAuthExpired) {
        onAuthExpired();
      } else {
        setError(`Failed to load audit logs: ${err.message}`);
      }
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    fetchLogs();
  }, [modeFilter]);

  const filtered = logs.filter((l) => {
    if (riskFilter && l.risk_level !== riskFilter) return false;
    if (search.trim()) {
      const q = search.trim().toLowerCase();
      const hay = `${l.request_id || ''} ${l.event_type || ''} ${l.action || ''} ${l.message_safe || ''} ${l.customer_id || ''}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold text-white">PII-Free Security Audit Logs</h2>
          <p className="text-sm text-slate-400">
            Scrubbed audit events persisted without raw prompts, raw PII, secrets, or tokens.
            {principal?.role === 'customer' && ' Showing records for your account only.'}
            {isDemoVisitor && ' Showing up to 50 sanitized shared demo records; isolated demo visitor actions do not mutate the shared audit log.'}
          </p>
        </div>
        <span className="badge-pass">
          <FileLock2 className="h-3.5 w-3.5" aria-hidden="true" />
          Zero Raw PII Stored
        </span>
      </div>

      {/* Filters */}
      <div className="card p-3 flex flex-wrap items-center gap-2">
        <div className="relative flex-1 min-w-[200px]">
          <Search className="h-3.5 w-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" aria-hidden="true" />
          <input
            type="search"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            aria-label="Search audit logs"
            placeholder="Search request ID, event, action, or message..."
            className="input-field w-full pl-8 py-1.5 text-xs"
          />
        </div>
        <select
          value={modeFilter}
          onChange={(e) => setModeFilter(e.target.value)}
          aria-label="Filter by pipeline mode"
          className="input-field py-1.5 text-xs"
        >
          <option value="">All Modes</option>
          <option value="protected">protected</option>
          <option value="baseline">baseline</option>
          <option value="policy_gate">policy_gate</option>
          <option value="eval">eval</option>
        </select>
        <select
          value={riskFilter}
          onChange={(e) => setRiskFilter(e.target.value)}
          aria-label="Filter by risk level"
          className="input-field py-1.5 text-xs"
        >
          <option value="">All Risk Levels</option>
          <option value="LOW">LOW</option>
          <option value="MEDIUM">MEDIUM</option>
          <option value="HIGH">HIGH</option>
          <option value="CRITICAL">CRITICAL</option>
        </select>
        <button type="button" onClick={fetchLogs} disabled={loading} className="btn-secondary py-1.5">
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
          Refresh
        </button>
      </div>

      {error && (
        <div role="alert" className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-2.5 text-xs text-rose-200">
          {error}
        </div>
      )}

      <div className="card overflow-x-auto">
        {loading && logs.length === 0 ? (
          <p className="text-sm text-slate-400">Loading audit logs...</p>
        ) : filtered.length === 0 ? (
          <p className="text-sm text-slate-400">
            {logs.length === 0
              ? 'No audit entries yet. Interact with Compare Mode, Policy Gate, or the Evaluation runner to generate safe audit events.'
              : 'No audit entries match the current filters.'}
          </p>
        ) : (
          <table className="w-full text-left text-xs tabular-nums">
            <thead className="border-b border-slate-800 text-slate-400">
              <tr>
                <th className="py-2 pr-3">Time</th>
                <th className="py-2 pr-3">Request / Run ID</th>
                <th className="py-2 pr-3">Mode</th>
                <th className="py-2 pr-3">Event</th>
                <th className="py-2 pr-3">Action</th>
                <th className="py-2 pr-3">Risk</th>
                <th className="py-2 pr-3">PII Red.</th>
                <th className="py-2 pr-3">Sanitized Message</th>
                <th className="py-2">Meta</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70 text-slate-300">
              {filtered.map((l) => {
                const hasMeta = l.metadata && Object.keys(l.metadata).length > 0;
                const expanded = expandedId === l.id;
                return (
                  <React.Fragment key={l.id}>
                    <tr>
                      <td className="py-2 pr-3 whitespace-nowrap text-slate-400">{l.created_at}</td>
                      <td className="py-2 pr-3 font-mono text-blue-300 whitespace-nowrap">
                        {l.request_id || '—'}
                      </td>
                      <td className="py-2 pr-3 font-mono">{l.mode}</td>
                      <td className="py-2 pr-3">{l.event_type}</td>
                      <td className="py-2 pr-3 font-mono">{l.action}</td>
                      <td className="py-2 pr-3">
                        <span
                          className={
                            l.risk_level === 'LOW'
                              ? 'badge-pass'
                              : l.risk_level === 'MEDIUM'
                              ? 'badge-warn'
                              : 'badge-fail'
                          }
                        >
                          {l.risk_level}
                        </span>
                      </td>
                      <td className="py-2 pr-3 font-mono">{l.pii_entities_count}</td>
                      <td className="py-2 pr-3 text-slate-300 max-w-md break-words">{l.message_safe}</td>
                      <td className="py-2">
                        {hasMeta ? (
                          <button
                            type="button"
                            onClick={() => setExpandedId(expanded ? null : l.id)}
                            className="text-[11px] text-blue-400 hover:text-blue-300 underline"
                          >
                            {expanded ? 'Hide' : 'View'}
                          </button>
                        ) : (
                          <span className="text-slate-600">—</span>
                        )}
                      </td>
                    </tr>
                    {expanded && hasMeta && (
                      <tr className="bg-slate-950/70">
                        <td colSpan={9} className="px-3 py-2">
                          <pre className="text-[11px] font-mono text-slate-300 whitespace-pre-wrap break-all">
                            {JSON.stringify(l.metadata, null, 2)}
                          </pre>
                        </td>
                      </tr>
                    )}
                  </React.Fragment>
                );
              })}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}
