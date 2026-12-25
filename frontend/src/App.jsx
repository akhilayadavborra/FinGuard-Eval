import React, { useCallback, useEffect, useState } from 'react';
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
  Play,
  RefreshCw,
  AlertTriangle,
} from 'lucide-react';
import { api, clearAuthToken, getAuthToken, setAuthToken } from './api';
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
  const [ephemeralRunIds, setEphemeralRunIds] = useState([]);
  const [fairnessReport, setFairnessReport] = useState(null);
  const [loadingEval, setLoadingEval] = useState(false);
  const [apiError, setApiError] = useState('');
  const [principal, setPrincipal] = useState(null);
  const [sessionExpired, setSessionExpired] = useState(false);
  const [loginUser, setLoginUser] = useState('');
  const [loginPass, setLoginPass] = useState('');
  const [loginError, setLoginError] = useState('');
  const [signingIn, setSigningIn] = useState(false);
  const [launchingDemo, setLaunchingDemo] = useState(false);

  const handleAuthExpired = useCallback((message) => {
    clearAuthToken();
    setPrincipal(null);
    setCustomers([]);
    setTransactions([]);
    setRefunds([]);
    setLatestRun(null);
    setEvalRuns([]);
    setEphemeralRunIds([]);
    setFairnessReport(null);
    setSessionExpired(true);
    setLoginError(
      message || 'Your session has expired. Launch a new demo session or sign in again to continue.'
    );
    setTab('overview');
  }, []);

  const refreshData = useCallback(async () => {
    try {
      const h = await api.health();
      setHealth(h);
      if (!getAuthToken()) {
        setPrincipal(null);
        return;
      }
      const me = await api.me();
      setPrincipal(me);
      setSessionExpired(false);
      const [c, t, rf] = await Promise.all([api.customers(), api.transactions(), api.refunds()]);
      setCustomers(c.customers || []);
      setTransactions(t.transactions || []);
      setRefunds(rf.refunds || []);
      if (me.role === 'admin' || me.role === 'demo_visitor') {
        const persisted = (await api.listEvalRuns()) || [];
        setEvalRuns((prev) => {
          const persistedIds = new Set(persisted.map((r) => r.run_id));
          const inMemoryOnly = prev.filter((r) => !persistedIds.has(r.run_id));
          return [...inMemoryOnly, ...persisted];
        });
        setLatestRun((prev) => {
          if (prev) return prev;
          return persisted.length > 0 ? persisted[0] : null;
        });
      } else {
        setEvalRuns([]);
        setLatestRun(null);
        setEphemeralRunIds([]);
        setFairnessReport(null);
      }
      setApiError('');
    } catch (err) {
      if (err.status === 401 || String(err.message).toLowerCase().includes('authentication token')) {
        handleAuthExpired();
      } else if (err.status === 403 && getAuthToken()) {
        clearAuthToken();
        setPrincipal(null);
        setLoginError(err.message || 'Session access denied. Please start a new session.');
      } else {
        setApiError(`Unable to reach the backend API: ${err.message}`);
      }
    }
  }, [handleAuthExpired]);

  useEffect(() => {
    refreshData();
  }, [refreshData]);

  async function handleStartPublicDemo() {
    setLoginError('');
    setApiError('');
    setLaunchingDemo(true);
    try {
      const res = await api.startPublicDemo();
      setAuthToken(res.access_token);
      setSessionExpired(false);
      setEphemeralRunIds([]);
      setFairnessReport(null);
      setLatestRun(null);
      setEvalRuns([]);
      await refreshData();
    } catch (err) {
      setLoginError(`Could not launch public demo: ${err.message}`);
    } finally {
      setLaunchingDemo(false);
    }
  }

  async function handleLogin(e) {
    e.preventDefault();
    setLoginError('');
    setApiError('');
    setSigningIn(true);
    try {
      const res = await api.login(loginUser.trim(), loginPass);
      setAuthToken(res.access_token);
      setLoginPass('');
      setSessionExpired(false);
      setEphemeralRunIds([]);
      setFairnessReport(null);
      setLatestRun(null);
      setEvalRuns([]);
      await refreshData();
    } catch (err) {
      setLoginError(`Sign-in failed: ${err.message}`);
    } finally {
      setSigningIn(false);
    }
  }

  function handleLogout() {
    clearAuthToken();
    setPrincipal(null);
    setCustomers([]);
    setTransactions([]);
    setRefunds([]);
    setLatestRun(null);
    setEvalRuns([]);
    setEphemeralRunIds([]);
    setFairnessReport(null);
    setApiError('');
    setSessionExpired(false);
    setLoginError('');
    setTab('overview');
  }

  async function handleRunEval(overrides = {}) {
    setLoadingEval(true);
    setApiError('');
    try {
      const isDemoVisitor = principal?.role === 'demo_visitor';
      const defaultReps = isDemoVisitor ? 1 : 5;
      const payload = {
        dataset_name: 'eval_dataset.json',
        repetitions: defaultReps,
        ...overrides,
      };
      const summary = await api.runEval(payload);
      if (isDemoVisitor) {
        setEphemeralRunIds((prev) =>
          prev.includes(summary.run_id) ? prev : [summary.run_id, ...prev]
        );
      }
      setLatestRun(summary);
      setEvalRuns((prev) => [summary, ...prev.filter((r) => r.run_id !== summary.run_id)]);
      if (summary.fairness) {
        setFairnessReport(summary.fairness);
      }
    } catch (err) {
      if (err.status === 401) {
        handleAuthExpired();
      } else {
        setApiError(`Evaluation failed: ${err.message}`);
      }
    } finally {
      setLoadingEval(false);
    }
  }

  const evalDemoMode = Boolean(health?.eval_demo_mode);
  const publicDemoEnabled = Boolean(health?.public_demo_enabled);
  const isDemoVisitor = principal?.role === 'demo_visitor';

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
          <div className="max-w-lg mx-auto py-6 space-y-4">
            {sessionExpired && (
              <div
                role="alert"
                className="rounded-lg border border-amber-500/40 bg-amber-500/10 px-4 py-3 text-xs text-amber-200 flex items-start gap-2"
              >
                <AlertTriangle className="h-4 w-4 mt-0.5 shrink-0 text-amber-300" aria-hidden="true" />
                <div className="space-y-1">
                  <div className="font-semibold text-amber-100">Session expired</div>
                  <div>{loginError || 'Launch a new interactive demo session or sign in again.'}</div>
                </div>
              </div>
            )}

            {publicDemoEnabled && (
              <div className="card border-blue-500/40 space-y-3">
                <div>
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <h2 className="text-lg font-semibold text-white">Public Interactive Demo</h2>
                    <span className="badge-info">No Passcode Required</span>
                  </div>
                  <p className="text-xs text-slate-300 mt-1.5">
                    Explore all six sections — Overview, Compare Mode, Policy Gate, Benchmarks, Fairness, and Audit Logs — in a restricted sandbox using synthetic seeded records and a simulated SQLite ledger. No real money is transferred, and administrative reset is disabled.
                  </p>
                </div>
                <button
                  type="button"
                  onClick={handleStartPublicDemo}
                  disabled={launchingDemo}
                  className="btn-primary w-full"
                >
                  {launchingDemo ? (
                    <RefreshCw className="h-4 w-4 animate-spin" aria-hidden="true" />
                  ) : (
                    <Play className="h-4 w-4" aria-hidden="true" />
                  )}
                  {launchingDemo
                    ? 'Launching Demo Session...'
                    : sessionExpired
                    ? 'Launch New Demo Session'
                    : 'Launch Interactive Demo'}
                </button>
                {loginError && !sessionExpired && (
                  <div
                    role="alert"
                    className="rounded border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-300"
                  >
                    {loginError}
                  </div>
                )}
              </div>
            )}

            {health && !publicDemoEnabled && (
              <div className="rounded-lg border border-slate-800 bg-slate-900/70 px-4 py-2.5 text-xs text-slate-400">
                Public interactive demo access is currently disabled on this server. Sign in below with an authorized account.
              </div>
            )}

            <form onSubmit={handleLogin} className="card space-y-4">
              <div>
                <h2 className="text-base font-semibold text-white">Credential Sign-In</h2>
                <p className="text-xs text-slate-400 mt-1">
                  Lightweight HMAC bearer-token sign-in for local evaluation only (not production-grade auth). Use an authorized account or simulated customer ID.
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
                  placeholder="e.g. CUST-101"
                  className="input-field w-full"
                />
              </div>
              <div>
                <label htmlFor="login-pass" className="block text-xs font-medium text-slate-300 mb-1">
                  Passcode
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
              {loginError && !publicDemoEnabled && !sessionExpired && (
                <div role="alert" className="rounded border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-300">
                  {loginError}
                </div>
              )}
              <button type="submit" disabled={signingIn} className="btn-secondary w-full py-2 text-sm">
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
                {isDemoVisitor && (
                  <span className="badge-info">Public Demo Sandbox · Synthetic Data</span>
                )}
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
                ephemeralRunIds={ephemeralRunIds}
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
                onAuthExpired={handleAuthExpired}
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
                onAuthExpired={handleAuthExpired}
              />
            )}
            {tab === 'eval' && (
              <EvaluationView
                latestRun={latestRun}
                evalRuns={evalRuns}
                ephemeralRunIds={ephemeralRunIds}
                onSelectRun={setLatestRun}
                onRunEval={handleRunEval}
                loadingEval={loadingEval}
                health={health}
                principal={principal}
                evalDemoMode={evalDemoMode}
                onAuthExpired={handleAuthExpired}
              />
            )}
            {tab === 'fairness' && (
              <FairnessView
                initialReport={fairnessReport || latestRun?.fairness}
                report={fairnessReport}
                onReportChange={setFairnessReport}
                health={health}
                principal={principal}
                evalDemoMode={evalDemoMode}
                onAuthExpired={handleAuthExpired}
              />
            )}
            {tab === 'audit' && (
              <AuditLogView
                principal={principal}
                onAuthExpired={handleAuthExpired}
              />
            )}
          </>
        )}
      </main>

      <footer className="border-t border-slate-900 px-4 py-3 text-center text-[11px] text-slate-500">
        FinGuard-Eval uses synthetic records and a simulated SQLite ledger only — no real money is transferred, and synthetic benchmarks do not prove real-world security or demographic fairness.
      </footer>
    </div>
  );
}
