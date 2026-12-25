import test from 'node:test';
import assert from 'node:assert/strict';

// Minimal in-memory sessionStorage & localStorage fakes (proves localStorage is never touched)
function createStorage() {
  const map = new Map();
  return {
    getItem: (k) => (map.has(k) ? map.get(k) : null),
    setItem: (k, v) => map.set(k, String(v)),
    removeItem: (k) => map.delete(k),
    clear: () => map.clear(),
    get size() {
      return map.size;
    },
  };
}

globalThis.sessionStorage = createStorage();
globalThis.localStorage = createStorage();

const { api, clearAuthToken, formatApiError, getAuthToken, setAuthToken } = await import('../src/api.js');

test('public demo launch calls POST /api/auth/demo and attaches bearer token from sessionStorage only', async () => {
  globalThis.sessionStorage.clear();
  globalThis.localStorage.clear();

  const calls = [];
  globalThis.fetch = async (url, options = {}) => {
    calls.push({ url, options });
    if (url === '/api/auth/demo') {
      return new Response(
        JSON.stringify({
          access_token: 'demo.tok.sig',
          token_type: 'bearer',
          role: 'demo_visitor',
          customer_id: null,
          expires_in: 1800,
          demo_auth_warning: 'Restricted public demo session only.',
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }
    return new Response(JSON.stringify({ ok: true }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  };

  const res = await api.startPublicDemo();
  assert.equal(calls[0].url, '/api/auth/demo');
  assert.equal(calls[0].options.method, 'POST');
  assert.equal(res.role, 'demo_visitor');

  setAuthToken(res.access_token);
  assert.equal(getAuthToken(), 'demo.tok.sig');
  assert.equal(globalThis.localStorage.size, 0, 'localStorage must remain untouched');

  await api.me();
  assert.equal(calls[1].options.headers.Authorization, 'Bearer demo.tok.sig');

  clearAuthToken();
  assert.equal(getAuthToken(), '');
});

test('formatApiError handles 429 Retry-After, 403 disabled demo, 401 expiry, and safe 500 messages', () => {
  assert.equal(
    formatApiError(429, JSON.stringify({ detail: 'Rate limit exceeded.' }), '17'),
    'HTTP 429: Rate limit exceeded. Please retry in 17s.'
  );
  assert.equal(
    formatApiError(403, JSON.stringify({ detail: 'Public demo access is disabled.' })),
    'HTTP 403: Public demo access is disabled.'
  );
  assert.equal(
    formatApiError(401, JSON.stringify({ detail: 'Authentication token expired.' })),
    'HTTP 401: Authentication token expired.'
  );
  assert.equal(
    formatApiError(500, 'Traceback (most recent call last): secret stack trace'),
    'HTTP 500: Internal server error. Please try again later.'
  );
});

test('API client propagates HTTP status and Retry-After on failed responses', async () => {
  globalThis.fetch = async () =>
    new Response(JSON.stringify({ detail: 'Another benchmark is currently running.' }), {
      status: 429,
      headers: { 'Content-Type': 'application/json', 'Retry-After': '10' },
    });

  await assert.rejects(
    () => api.runEval({ dataset_name: 'eval_dataset.json', repetitions: 1 }),
    (err) => {
      assert.equal(err.status, 429);
      assert.equal(err.retryAfter, '10');
      assert.match(err.message, /Retry in 10s/i);
      return true;
    }
  );
});

test('existing customer login uses POST /api/auth/token and auditLogs respects limit parameter', async () => {
  const calls = [];
  globalThis.fetch = async (url, options = {}) => {
    calls.push({ url, options });
    return new Response(JSON.stringify({ access_token: 'cust.tok.sig', role: 'customer', customer_id: 'CUST-101' }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  };

  await api.login('CUST-101', 'placeholder-pass');
  assert.equal(calls[0].url, '/api/auth/token');
  assert.equal(calls[0].options.method, 'POST');
  assert.deepEqual(JSON.parse(calls[0].options.body), {
    username: 'CUST-101',
    passcode: 'placeholder-pass',
  });

  await api.auditLogs('protected', 50);
  assert.equal(calls[1].url, '/api/audit-logs?mode=protected&limit=50');
});
