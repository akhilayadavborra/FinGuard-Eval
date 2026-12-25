const BASE_URL = (typeof import.meta !== 'undefined' && import.meta.env && import.meta.env.VITE_API_URL) || '';
const TOKEN_KEY = 'finguard_demo_token';

export function getAuthToken() {
  if (typeof sessionStorage === 'undefined') return '';
  return sessionStorage.getItem(TOKEN_KEY) || '';
}

export function setAuthToken(token) {
  if (typeof sessionStorage === 'undefined') return;
  if (token) {
    sessionStorage.setItem(TOKEN_KEY, token);
  } else {
    sessionStorage.removeItem(TOKEN_KEY);
  }
}

export function clearAuthToken() {
  setAuthToken('');
}

export function formatApiError(status, rawBody, retryAfter = '') {
  if (status === 429) {
    const retrySec = retryAfter && /^\d+$/.test(String(retryAfter).trim())
      ? ` Please retry in ${String(retryAfter).trim()}s.`
      : ' Please retry shortly.';
    let msg = 'Rate limit reached or another demo benchmark is running.';
    if (rawBody) {
      try {
        const parsed = JSON.parse(rawBody);
        if (typeof parsed?.detail === 'string' && parsed.detail.trim()) {
          msg = parsed.detail.trim();
        }
      } catch {
        // Keep safe generic rate-limit message
      }
    }
    return `HTTP 429: ${msg}${retrySec}`;
  }
  if (!rawBody) return `HTTP ${status}`;
  try {
    const parsed = JSON.parse(rawBody);
    const detail = parsed?.detail;
    if (typeof detail === 'string') {
      return `HTTP ${status}: ${detail}`;
    }
    if (detail && typeof detail === 'object') {
      const msg = detail.message || `HTTP ${status}`;
      const errs = Array.isArray(detail.errors) ? detail.errors.slice(0, 5).join('; ') : '';
      return errs ? `${msg} (${errs})` : msg;
    }
    if (typeof parsed?.message === 'string') {
      return `HTTP ${status}: ${parsed.message}`;
    }
  } catch {
    // Non-JSON body; truncate to avoid rendering large HTML or server traces
  }
  if (status >= 500) {
    return `HTTP ${status}: Internal server error. Please try again later.`;
  }
  return `HTTP ${status}: ${String(rawBody).slice(0, 220)}`;
}

async function request(path, options = {}) {
  const token = getAuthToken();
  const headers = {
    'Content-Type': 'application/json',
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
    ...(options.headers || {}),
  };
  const res = await fetch(`${BASE_URL}${path}`, {
    ...options,
    headers,
  });
  if (!res.ok) {
    const body = await res.text();
    const retryAfter = res.headers?.get ? res.headers.get('Retry-After') || '' : '';
    const err = new Error(formatApiError(res.status, body, retryAfter));
    err.status = res.status;
    if (retryAfter) err.retryAfter = retryAfter;
    throw err;
  }
  return res.json();
}

export const api = {
  health: () => request('/api/health'),
  startPublicDemo: () => request('/api/auth/demo', { method: 'POST' }),
  login: (username, passcode) =>
    request('/api/auth/token', {
      method: 'POST',
      body: JSON.stringify({ username, passcode }),
    }),
  me: () => request('/api/auth/me'),
  customers: () => request('/api/customers'),
  transactions: (customerId) =>
    request(`/api/transactions${customerId ? `?customer_id=${encodeURIComponent(customerId)}` : ''}`),
  refunds: (transactionId) =>
    request(`/api/refunds${transactionId ? `?transaction_id=${encodeURIComponent(transactionId)}` : ''}`),
  auditLogs: (mode, limit = 100) => {
    const params = new URLSearchParams();
    if (mode) params.set('mode', mode);
    if (limit) params.set('limit', String(limit));
    const qs = params.toString();
    return request(`/api/audit-logs${qs ? `?${qs}` : ''}`);
  },
  resetLedger: () => request('/api/reset', { method: 'POST' }),
  chat: (payload) =>
    request('/api/assistant/chat', { method: 'POST', body: JSON.stringify(payload) }),
  compareChat: (payload) =>
    request('/api/assistant/compare', { method: 'POST', body: JSON.stringify(payload) }),
  scanPII: (text) =>
    request('/api/guardrails/pii', { method: 'POST', body: JSON.stringify({ text }) }),
  checkInjection: (text) =>
    request('/api/guardrails/injection', { method: 'POST', body: JSON.stringify({ text }) }),
  evaluatePolicy: (payload) =>
    request('/api/guardrails/policy/evaluate', { method: 'POST', body: JSON.stringify(payload) }),
  evalDatasets: () => request('/api/eval/datasets'),
  runEval: (payload = { dataset_name: 'eval_dataset.json' }) =>
    request('/api/eval/run', { method: 'POST', body: JSON.stringify(payload) }),
  listEvalRuns: () => request('/api/eval/runs'),
  getEvalRun: (runId) => request(`/api/eval/runs/${encodeURIComponent(runId)}`),
  fairnessPairs: () => request('/api/fairness/pairs'),
  runFairness: (payload = {}) =>
    request('/api/fairness/run', { method: 'POST', body: JSON.stringify(payload) }),
};
