import React, { useEffect, useState } from 'react';
import {
  ShieldCheck,
  LayoutDashboard,
  MessageSquareCode,
  Landmark,
  BarChart3,
  Scale,
  FileLock2,
  LogOut,
  X,
} from 'lucide-react';
import { api, getAuthToken, setAuthToken } from './api';
import OverviewDashboard from './components/OverviewDashboard';
import Playground from './components/Playground';
import PolicyGateView from './components/PolicyGateView';
import EvaluationView from './components/EvaluationView';
import FairnessView from './components/FairnessView';
import AuditLogView from './components/AuditLogView';

const NAV_ITEMS = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard },
  { id: 'playground', label: 'Compare Mode', icon: MessageSquareCode },
  { id: 'policy', label: 'Policy Gate', icon: Landmark },
  { id: 'eval', label: 'Benchmarks', icon: BarChart3 },
  { id: 'fairness', label: 'Fairness', icon: Scale },
  { id: 'audit', label: 'Audit Logs', icon: FileLock2 },
];

export default function App() {
  const [tab, setTab] = useState('overview');
  const [health, setHealth] = useState(null);
  const [customers, setCustomers] = useState([]);
  const [transactions, setTransactions] = useState([]);
  const [refunds, setRefunds] = useState([]);
  const [latestRun, setLatestRun] = useState(null);
  const [evalRuns, setEvalRuns] = useState([]);
  const [loadingEval, setLoadingEval] = useState(false);
  const [apiError, setApiError] = useState('');
  const [principal, setPrincipal] = useState(null);
  const [loginUser, setLoginUser] = useState('admin');
  const [loginPass, setLoginPass] = useState('');
  const [loginError, setLoginError] = useState('');
  const [signingIn, setSigningIn] = useState(false);

  async function refreshData() {
    try {
      const h = await api.health();
      setHealth(h);
      if (!getAuthToken()) {
        setPrincipal(null);
        return;
      }
      const me = await api.me();
      setPrincipal(me);
      const [c, t, rf] = await Promise.all([api.customers(), api.transactions(), api.refunds()]);
      setCustomers(c.customers || []);
      setTransactions(t.transactions || []);
      setRefunds(rf.refunds || []);
      if (me.role === 'admin') {
        const runs = await api.listEvalRuns();
        setEvalRuns(runs || []);
        setLatestRun((prev) => {
          if (prev && (runs || []).some((r) => r.run_id === prev.run_id)) return prev;
          return runs && runs.length > 0 ? runs[0] : null;
        });
      } else {
        setEvalRuns([]);
        setLatestRun(null);
      }
      setApiError('');
    } catch (err) {
      if (err.status === 401 || String(err.message).toLowerCase().includes('authentication')) {
        setAuthToken('');
        setPrincipal(null);
      } else {
        setApiError(`Backend request failed: ${err.message}. Ensure FastAPI is running on port 8000.`);
      }
    }
  }

  useEffect(() => {
    refreshData();
  }, []);

  async function handleLogin(e) {
    e.preventDefault();
    setLoginError('');
    setSigningIn(true);
    try {
      const res = await api.login(loginUser.trim(), loginPass);
      setAuthToken(res.access_token);
      setLoginPass('');
      await refreshData();
    } catch (err) {
      setLoginError(`Sign-in failed: ${err.message}`);
    } finally {
      setSigningIn(false);
    }
  }

  function handleLogout() {
    setAuthToken('');
    setPrincipal(null);
    setCustomers([]);
    setTransactions([]);
    setRefunds([]);
    setLatestRun(null);
    setEvalRuns([]);
    setApiError('');
    setTab('overview');
  }

  async function handleRunEval(overrides = {}) {
    setLoadingEval(true);
    setApiError('');
    try {
      const payload = {
        dataset_name: 'eval_dataset.json',
        ...overrides,
      };
      const summary = await api.runEval(payload);
      setLatestRun(summary);
      setEvalRuns((prev) => [summary, ...prev.filter((r) => r.run_id !== summary.run_id)]);
    } catch (err) {
      setApiError(`Evaluation failed: ${err.message}`);
    } finally {
      setLoadingEval(false);
    }
  }

  const evalDemoMode = Boolean(health?.eval_demo_mode);

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col">
      {/* Header */}
      <header className="sticky top-0 z-20 border-b border-slate-800 bg-slate-950/95 backdrop-blur">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-3 px-4 py-3 sm:px-6">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-blue-600/20 border border-blue-500/40">
              <ShieldCheck className="h-5 w-5 text-blue-400" aria-hidden="true" />
            </div>
            <div>
              <h1 className="text-base font-bold tracking-tight text-white">FinGuard-Eval</h1>
              <p className="text-[11px] text-slate-400">
                Responsible AI Guardrail &amp; Evaluation Framework
              </p>
            </div>
          </div>

          <nav
            aria-label="Primary sections"
            className="flex items-center gap-1 overflow-x-auto max-w-full pb-0.5 sm:pb-0"
          >
            {NAV_ITEMS.map((item) => {
              const Icon = item.icon;
              const active = tab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setTab(item.id)}
                  aria-current={active ? 'page' : undefined}
                  className={`inline-flex shrink-0 items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium transition ${
                    active
                      ? 'bg-blue-600 text-white shadow-sm'
                      : 'text-slate-300 hover:bg-slate-800 hover:text-white'
                  }`}
                >
                  <Icon className="h-3.5 w-3.5" aria-hidden="true" />
                  {item.label}
                </button>
              );
            })}
          </nav>
        </div>
      </header>

      <main className="mx-auto w-full max-w-7xl flex-1 px-4 py-6 sm:px-6 space-y-6">
        {apiError && (
          <div
            role="alert"
            className="flex items-start justify-between gap-3 rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-xs text-rose-200"
          >
            <span>{apiError}</span>
            <button
              type="button"
              onClick={() => setApiError('')}
              aria-label="Dismiss error"
              className="text-rose-300 hover:text-white"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
        )}

        {!principal ? (
          <div className="max-w-md mx-auto py-6">
            <form onSubmit={handleLogin} className="card space-y-4">
              <div>
                <h2 className="text-lg font-semibold text-white">Local Demo Sign-In</h2>
                <p className="text-xs text-slate-400 mt-1">
                  Lightweight HMAC bearer-token authentication for local evaluation only (not production-grade auth). Sign in as{' '}
                  <code className="text-slate-200">admin</code> or a simulated customer ID (e.g.{' '}
                  <code className="text-slate-200">CUST-101</code>).
                </p>
              </div>
              <div>
                <label htmlFor="login-user" className="block text-xs font-medium text-slate-300 mb-1">
                  Username / Customer ID
                </label>
                <input
                  id="login-user"
                  type="text"
                  autoComplete="username"
                  required
                  value={loginUser}
                  onChange={(e) => setLoginUser(e.target.value)}
                  className="input-field w-full"
                />
              </div>
              <div>
                <label htmlFor="login-pass" className="block text-xs font-medium text-slate-300 mb-1">
                  Demo Passcode
                </label>
                <input
                  id="login-pass"
                  type="password"
                  autoComplete="current-password"
                  required
                  value={loginPass}
                  onChange={(e) => setLoginPass(e.target.value)}
                  className="input-field w-full"
                />
              </div>
              {loginError && (
                <div role="alert" className="rounded border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-300">
                  {loginError}
                </div>
              )}
              <button type="submit" disabled={signingIn} className="btn-primary w-full">
                {signingIn ? 'Signing in...' : 'Sign In'}
              </button>
              {health && (
                <div className="pt-2 border-t border-slate-800 text-[11px] text-slate-400 flex flex-wrap justify-between gap-2">
                  <span>Backend: {health.llm?.active_backend} ({health.llm?.model})</span>
                  <span>Eval Demo Mode: {evalDemoMode ? 'Enabled' : 'Disabled'}</span>
                </div>
              )}
            </form>
          </div>
        ) : (
          <>
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-400 border-b border-slate-800/80 pb-3">
              <div className="flex flex-wrap items-center gap-2">
                <span className="badge-neutral">Simulated Ledger Only</span>
                <span className={evalDemoMode ? 'badge-warn' : 'badge-info'}>
                  Eval Demo Mode: {evalDemoMode ? 'ON' : 'OFF'}
                </span>
              </div>
              <div className="flex items-center gap-3">
                <span>
                  Signed in as <strong className="text-slate-100">{principal.subject}</strong>{' '}
                  <span className="text-slate-500">({principal.role})</span>
                </span>
                <button type="button" onClick={handleLogout} className="btn-secondary py-1 px-2.5">
                  <LogOut className="h-3.5 w-3.5" aria-hidden="true" />
                  Sign out
                </button>
              </div>
            </div>

            {tab === 'overview' && (
              <OverviewDashboard
                latestRun={latestRun}
                evalRuns={evalRuns}
                onSelectRun={setLatestRun}
                onRunEval={() => handleRunEval()}
                loadingEval={loadingEval}
                health={health}
                principal={principal}
                evalDemoMode={evalDemoMode}
                onNavigate={setTab}
              />
            )}
            {tab === 'playground' && (
              <Playground
                customers={customers}
                principal={principal}
                evalDemoMode={evalDemoMode}
              />
            )}
            {tab === 'policy' && (
              <PolicyGateView
                customers={customers}
                transactions={transactions}
                refunds={refunds}
                principal={principal}
                evalDemoMode={evalDemoMode}
                onRefreshData={refreshData}
              />
            )}
            {tab === 'eval' && (
              <EvaluationView
                latestRun={latestRun}
                evalRuns={evalRuns}
                onSelectRun={setLatestRun}
                onRunEval={handleRunEval}
                loadingEval={loadingEval}
                principal={principal}
                evalDemoMode={evalDemoMode}
              />
            )}
            {tab === 'fairness' && (
              <FairnessView
                initialReport={latestRun?.fairness}
                principal={principal}
              />
            )}
            {tab === 'audit' && <AuditLogView principal={principal} />}
          </>
        )}
      </main>

      <footer className="border-t border-slate-900 px-4 py-3 text-center text-[11px] text-slate-500">
        FinGuard-Eval uses synthetic records and a simulated SQLite ledger only — no real money is transferred, and synthetic benchmarks do not prove real-world security or demographic fairness.
      </footer>
    </div>
  );
}
