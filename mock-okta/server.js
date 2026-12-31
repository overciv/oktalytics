'use strict';
/**
 * Mock Okta API for local development, docker compose and tests. NOT a real Okta org.
 * Deterministic synthetic data: System Log (90 days), users, apps, authorization servers, token endpoint.
 * Run: `npm run mock-okta` (PORT_MOCK, default 4010).
 */
const http = require('http');

const APPS = [
  { id: '0oaMOCKsalesforce001', name: 'Salesforce (mock)', signOnMode: 'SAML_2_0', features: ['PUSH_NEW_USERS'] },
  { id: '0oaMOCKoffice365002', name: 'Office 365 (mock)', signOnMode: 'WS_FEDERATION', features: ['PUSH_NEW_USERS', 'PUSH_PROFILE_UPDATES'] },
  { id: '0oaMOCKcustomerportal3', name: 'Customer Portal (mock)', signOnMode: 'OPENID_CONNECT', features: [] },
  { id: '0oaMOCKmobileapp0004', name: 'Mobile App (mock)', signOnMode: 'OPENID_CONNECT', features: [] },
  { id: '0oaMOCKwiki000000005', name: 'Wiki (mock)', signOnMode: 'BOOKMARK', features: [] },
  { id: '0oaMOCKdeviceaccess06', name: 'desktop_logon', label: 'Desktop MFA', signOnMode: 'OPENID_CONNECT', features: [] },
  { id: '0oaMOCKaccessgateway07', name: 'Access Gateway (mock)', signOnMode: 'SAML_2_0', features: [] },
];
const M2M_CLIENT = '0oaMOCKm2mservice006';
const USER_POOL = 4000;
const STATUSES = ['ACTIVE', 'ACTIVE', 'ACTIVE', 'ACTIVE', 'ACTIVE', 'ACTIVE', 'ACTIVE', 'SUSPENDED', 'LOCKED_OUT', 'PASSWORD_EXPIRED', 'STAGED', 'PROVISIONED', 'RECOVERY', 'DEPROVISIONED'];

function rng(seed) { // mulberry32
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6D2B79F5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
function hashStr(s) { let h = 2166136261; for (const c of s) { h ^= c.charCodeAt(0); h = Math.imul(h, 16777619); } return h >>> 0; }

const uid = n => `00uMOCK${String(n).padStart(8, '0')}`;
const isoDay = d => d.toISOString().slice(0, 10);

const cache = new Map();
/** Events for one UTC day (YYYY-MM-DD), sorted ascending. Volume grows slowly over time and has a weekly pattern. */
function eventsForDay(day) {
  if (cache.has(day)) return cache.get(day);
  const r = rng(hashStr(day));
  const dow = new Date(day + 'T00:00:00Z').getUTCDay();
  const weekend = dow === 0 || dow === 6;
  const base = Math.round((weekend ? 120 : 380) * (0.9 + r() * 0.2));
  const out = [];
  let seq = 0;
  const push = (secOfDay, e) => {
    const ms = Date.parse(day + 'T00:00:00Z') + secOfDay * 1000 + Math.floor(r() * 999);
    out.push({
      uuid: `mock-${day}-${seq++}`, published: new Date(ms).toISOString(), eventType: e.eventType,
      actor: e.actor || { id: uid(e.u), type: 'User', alternateId: `user${e.u}@example.com`, displayName: `User ${e.u}` },
      outcome: e.outcome || { result: 'SUCCESS' },
      client: { device: e.device || 'Computer', ipAddress: '203.0.113.' + (1 + Math.floor(r() * 250)) },
      target: e.target || [], debugContext: { debugData: e.debug || {} },
    });
  };
  const appTarget = a => [{ id: a.id, type: 'AppInstance', displayName: a.name }];
  const wicRatio = 0.55; // share of "workforce-like" traffic; the rest looks like customer traffic
  for (let i = 0; i < base; i++) {
    const u = 1 + Math.floor(Math.pow(r(), 1.6) * USER_POOL); // skewed: some users very active
    const sec = Math.floor(r() * 86400);
    const tx = `tx-${day}-${i}`;
    const app = APPS[Math.floor(r() * APPS.length)];
    const fp = r() < 0.25;
    const roll = r();
    const dbg = { authnRequestId: tx };
    if (fp) { dbg.behaviors = '{New Geo-Location=NEGATIVE, New Device=NEGATIVE, SIGNED_NONCE}'; dbg.keyTypeUsedForAuthentication = r() < 0.6 ? 'USER_VERIFYING_BIO_OR_PIN' : 'USER_PRESENCE'; }
    if (roll < 0.06) { // failed password
      push(sec, { eventType: 'user.session.start', u, outcome: { result: 'FAILURE', reason: 'INVALID_CREDENTIALS' }, debug: dbg });
    } else if (roll < 0.12) { // abandoned after policy evaluation
      push(sec, { eventType: 'policy.evaluate_sign_on', u, outcome: { result: r() < 0.5 ? 'ALLOW' : 'CHALLENGE' }, debug: dbg });
    } else {
      push(sec, { eventType: 'policy.evaluate_sign_on', u, outcome: { result: 'CHALLENGE' }, debug: dbg });
      const mfaOk = r() > 0.07;
      push(sec + 3, { eventType: 'user.mfa.factor.challenge', u, debug: dbg });
      if (mfaOk) {
        push(sec + 9, { eventType: 'user.authentication.auth_via_mfa', u, debug: dbg });
        push(sec + 10, { eventType: 'user.session.start', u, debug: dbg, target: r() < wicRatio ? appTarget(app) : [] });
        push(sec + 11, { eventType: 'user.authentication.sso', u, debug: dbg, target: appTarget(app) });
        // a tenth of the users call an API protected by a custom (non-default) authorization server
        if (u % 10 === 0) push(sec + 14, { eventType: 'app.oauth2.as.token.grant.access_token', u, debug: { grantType: 'authorization_code', requestUri: '/oauth2/aus-api/v1/token' } });
        if (r() < 0.45) push(sec + 12, { eventType: 'app.oauth2.token.grant.access_token', u, target: appTarget(APPS[2]), debug: { grantType: 'authorization_code' } });
        if (r() < 0.3) push(sec + 13, { eventType: 'app.oauth2.token.grant.id_token', u, target: appTarget(APPS[2]), debug: { grantType: 'authorization_code' } });
      } else {
        push(sec + 9, { eventType: 'user.authentication.auth_via_mfa', u, outcome: { result: 'FAILURE', reason: 'INVALID_CREDENTIALS' }, debug: dbg });
        push(sec + 12, { eventType: 'user.mfa.factor.verify', u, outcome: { result: 'FAILURE' }, debug: dbg });
      }
    }
    if (r() < 0.012) push(sec, { eventType: 'user.mfa.factor.activate', u, outcome: { result: 'SUCCESS', reason: 'User set up SIGNED_NONCE factor' } });
    if (r() < 0.18) {
      const f = r() < 0.06;
      push(sec + 1, {
        eventType: 'system.email.delivery', u, outcome: f ? { result: 'FAILURE', reason: r() < 0.7 ? 'dropped' : 'bounce' } : { result: 'SUCCESS' },
        debug: f ? { providerMessage: ['Spam Reporting Address', 'Bounced Address', 'Unsubscribed Address'][Math.floor(r() * 3)] } : {},
      });
    }
  }
  // Machine-to-machine token grants (client credentials)
  const m2m = Math.round((weekend ? 400 : 1200) * (0.9 + r() * 0.2));
  for (let i = 0; i < m2m; i++) {
    push(Math.floor(r() * 86400), {
      eventType: i % 5 === 0 ? 'app.oauth2.as.token.grant.access_token' : 'app.oauth2.token.grant.access_token',
      actor: { id: M2M_CLIENT, type: 'PublicClientApp', displayName: 'M2M service' },
      debug: { grantType: 'client_credentials' }, target: [{ id: 'aus-default', type: 'AuthorizationServer' }],
    });
  }
  out.sort((a, b) => (a.published < b.published ? -1 : a.published > b.published ? 1 : a.uuid < b.uuid ? -1 : 1));
  cache.set(day, out);
  if (cache.size > 100) cache.delete(cache.keys().next().value);
  return out;
}

function logsBetween(sinceIso, untilIso) {
  const since = Date.parse(sinceIso), until = Date.parse(untilIso);
  const all = [];
  for (let t = Date.parse(sinceIso.slice(0, 10) + 'T00:00:00Z'); t <= until; t += 86400000) {
    for (const e of eventsForDay(isoDay(new Date(t)))) {
      const p = Date.parse(e.published);
      if (p >= since && p < until) all.push(e);
    }
  }
  return all;
}

function users() {
  return Array.from({ length: USER_POOL }, (_, i) => ({ id: uid(i + 1), status: STATUSES[hashStr('u' + i) % STATUSES.length], profile: { login: `user${i + 1}@example.com` } }));
}

const { createManagementMock } = require('./management');

function createMockServer() {
  const mgmt = createManagementMock();
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', c => chunks.push(c));
    req.on('end', () => dispatch(req, res, Buffer.concat(chunks).toString()));
  });
  server.management = mgmt.state;
  server.factorCalls = 0;   // tests: how many users were asked for their factors
  server.factorEvents = []; // tests: events returned for the factor-change log query
  function dispatch(req, res, rawBody) {
    const base = `http://${req.headers.host}`;
    const url = new URL(req.url, base);
    const send = (code, body, headers = {}) => {
      res.writeHead(code, { 'Content-Type': 'application/json', ...headers });
      res.end(JSON.stringify(body));
    };
    const paginate = (items, limit, pathName, extraParams) => {
      const after = parseInt(url.searchParams.get('after') || '0', 10);
      const page = items.slice(after, after + limit);
      const headers = {};
      if (after + limit < items.length) {
        const next = new URL(pathName, base);
        for (const [k, v] of Object.entries(extraParams)) next.searchParams.set(k, v);
        next.searchParams.set('after', String(after + limit));
        headers.Link = `<${next.toString()}>; rel="next"`;
      }
      send(200, page, headers);
    };

    let body; try { body = rawBody ? JSON.parse(rawBody) : undefined; } catch { body = undefined; }
    if (mgmt.handle(req, url, body, send, code => { res.writeHead(code); res.end(); })) return;

    if (url.pathname === '/oauth2/v1/token' && req.method === 'POST') {
      return send(200, { access_token: 'mock-access-token', token_type: 'Bearer', expires_in: 3600, scope: 'okta.logs.read' });
    }
    if (url.pathname === '/api/v1/logs') {
      const now = new Date();
      const since = url.searchParams.get('since') || new Date(now.getTime() - 7 * 86400000).toISOString();
      const until = url.searchParams.get('until') || now.toISOString();
      const limit = Math.min(parseInt(url.searchParams.get('limit') || '100', 10), 1000);
      const cutoff = Date.now() - 90 * 86400000;
      const effSince = new Date(Math.max(Date.parse(since), cutoff)).toISOString();
      const effUntil = new Date(Math.min(Date.parse(until), Date.now())).toISOString();
      if ((url.searchParams.get('filter') || '').includes('"user.mfa.factor.')) return paginate(server.factorEvents, limit, '/api/v1/logs', { since, until, limit: String(limit) });
      if ((url.searchParams.get('filter') || '').includes('"workflows.')) {
        const ev = (flow, type, minutes) => ({ eventType: 'workflows.user.flow.' + type, published: new Date(now.getTime() - minutes * 60000).toISOString(), target: [{ id: flow, type: 'Flow' }] });
        return paginate([ev('flow-1', 'activate', 50), ev('flow-2', 'activate', 40), ev('flow-3', 'activate', 30), ev('flow-3', 'deactivate', 20)], limit, '/api/v1/logs', { since, until, limit: String(limit) });
      }
      const items = logsBetween(effSince, effUntil);
      return paginate(items, limit, '/api/v1/logs', { since, until, limit: String(limit) });
    }
    if (url.pathname === '/workload-principals/api/v2/ai-agents') return send(200, { data: [
      { id: 'wlp-1', status: 'ACTIVE', signOnProvider: { appInstanceId: APPS[0].id } },
      { id: 'wlp-2', status: 'INACTIVE', signOnProvider: { appInstanceId: APPS[1].id } },
    ], _links: {} });
    const fm = url.pathname.match(/^\/api\/v1\/users\/([^/]+)\/factors$/);
    if (fm) {
      server.factorCalls++;
      return send(200, hashStr(fm[1]) % 2 ? [{ factorType: 'push', status: 'ACTIVE' }] : [{ factorType: 'question', status: 'ACTIVE' }]);
    }
    if (url.pathname === '/api/v1/policies') return send(200, [{ id: 'access-1', status: 'ACTIVE' }]);
    if (url.pathname === '/api/v1/policies/access-1/rules') return send(200, [{ status: 'ACTIVE', conditions: { network: { connection: 'ZONE' } } }, { status: 'ACTIVE', conditions: {} }]);
    if (url.pathname === '/api/v1/users') return paginate(users(), Math.min(parseInt(url.searchParams.get('limit') || '200', 10), 200), '/api/v1/users', { limit: url.searchParams.get('limit') || '200' });
    if (url.pathname === '/api/v1/apps') return send(200, APPS.map(a => ({ ...a, label: a.label || a.name, status: 'ACTIVE' })));
    const m = url.pathname.match(/^\/api\/v1\/apps\/([^/]+)\/users$/);
    if (m) {
      const app = APPS.find(a => a.id === m[1]);
      if (!app) return send(404, { errorCode: 'E0000007', errorSummary: 'Not found' });
      const idx = APPS.indexOf(app);
      const assigned = users().filter(u => u.status === 'ACTIVE' && (hashStr(u.id + app.id) % 100) < 70 - idx * 10).map(u => ({ id: u.id, scope: 'GROUP' }));
      return paginate(assigned, Math.min(parseInt(url.searchParams.get('limit') || '500', 10), 500), url.pathname, { limit: url.searchParams.get('limit') || '500' });
    }
    const pm = url.pathname.match(/^\/api\/v1\/authorizationServers\/([^/]+)\/policies$/);
    if (pm) return send(200, pm[1] === 'default' ? [] : [{ id: 'pol1', status: 'ACTIVE', conditions: { clients: { include: ['0oaMOCKcustomerportal3', '0oaMOCKmobileapp0004'] } } }]);
    if (url.pathname === '/api/v1/authorizationServers') return send(200, [{ id: 'default', name: 'default', status: 'ACTIVE' }, { id: 'aus-custom-1', name: 'Custom AS', status: 'ACTIVE' }]);
    if (url.pathname === '/.well-known/openid-configuration') return send(200, { issuer: base });
    send(404, { errorCode: 'E0000007', errorSummary: `Mock does not implement ${url.pathname}` });
  }
  return server;
}

module.exports = { createMockServer, eventsForDay, APPS, M2M_CLIENT };

if (require.main === module) {
  const port = parseInt(process.env.PORT_MOCK || '4010', 10);
  createMockServer().listen(port, '0.0.0.0', () => console.log(`Mock Okta API listening on :${port}`));
}
