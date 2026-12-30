'use strict';
// In-memory subset of the Okta Management API used by scripts/setup-okta.ts (apps, groups, grants, client roles).
// Not a faithful implementation: just enough to test the setup script end to end.

function createManagementMock() {
  const groups = new Map(), apps = new Map(), grants = new Map(), roles = new Map(), appGroups = new Map();
  let seq = 0;
  const id = p => `${p}${String(++seq).padStart(4, '0')}`;
  const calls = [];

  // returns true when handled; `body` is the parsed JSON body (or undefined)
  function handle(req, url, body, send, sendEmpty) {
    const p = url.pathname, m = req.method;
    const isMgmt = p === '/api/v1/users/me' || p.startsWith('/api/v1/groups') || p.startsWith('/oauth2/v1/clients/') ||
      (p.startsWith('/api/v1/apps') && (m !== 'GET' || p !== '/api/v1/apps' || url.searchParams.has('q')) && !/^\/api\/v1\/apps\/[^/]+\/users$/.test(p));
    if (!isMgmt) return false;
    calls.push(`${m} ${p}`);
    if (!/^SSWS \S+/.test(req.headers.authorization || '')) { send(401, { errorCode: 'E0000011', errorSummary: 'Invalid token provided' }); return true; }

    if (p === '/api/v1/users/me') { send(200, { id: '00uME', profile: { login: 'admin@example.com' } }); return true; }

    if (p === '/api/v1/groups' && m === 'GET') {
      const q = (url.searchParams.get('q') || '').toLowerCase();
      send(200, [...groups.values()].filter(g => g.profile.name.toLowerCase().startsWith(q))); return true;
    }
    if (p === '/api/v1/groups' && m === 'POST') {
      if ([...groups.values()].some(g => g.profile.name === body.profile.name)) { send(400, { errorCode: 'E0000001', errorSummary: 'group exists' }); return true; }
      const g = { id: id('00g'), profile: body.profile }; groups.set(g.id, g); send(200, g); return true;
    }
    let r = p.match(/^\/api\/v1\/groups\/([^/]+)(?:\/users\/([^/]+))?$/);
    if (r) {
      const g = groups.get(r[1]);
      if (!g) { send(404, { errorCode: 'E0000007', errorSummary: 'Not found' }); return true; }
      if (m === 'PUT' && r[2]) { sendEmpty(204); return true; }
      if (m === 'DELETE') { groups.delete(g.id); sendEmpty(204); return true; }
    }

    if (p === '/api/v1/apps' && m === 'GET') {
      const q = (url.searchParams.get('q') || '').toLowerCase();
      send(200, [...apps.values()].filter(a => a.label.toLowerCase().startsWith(q))); return true;
    }
    if (p === '/api/v1/apps' && m === 'POST') {
      const oc = body.settings && body.settings.oauthClient;
      if (!oc || !oc.jwks || !oc.jwks.keys || !oc.jwks.keys[0] || !oc.jwks.keys[0].kid) { send(400, { errorCode: 'E0000001', errorSummary: 'jwks with kid required' }); return true; }
      if (!body.credentials || !body.credentials.oauthClient || body.credentials.oauthClient.token_endpoint_auth_method !== 'private_key_jwt') { send(400, { errorCode: 'E0000001', errorSummary: 'private_key_jwt required' }); return true; }
      const a = { ...body, id: id('0oa'), status: 'ACTIVE' };
      a.credentials = { oauthClient: { ...body.credentials.oauthClient, client_id: a.id } };
      apps.set(a.id, a); grants.set(a.id, []); send(200, a); return true;
    }
    r = p.match(/^\/api\/v1\/apps\/([^/]+)(?:\/(lifecycle\/(?:de)?activate|groups\/[^/]+|grants))?$/);
    if (r) {
      const a = apps.get(r[1]);
      if (!a) { send(404, { errorCode: 'E0000007', errorSummary: 'Not found' }); return true; }
      const sub = r[2];
      if (!sub && m === 'GET') { send(200, a); return true; }
      if (!sub && m === 'PUT') { Object.assign(a, body, { id: a.id, status: a.status }); send(200, a); return true; }
      if (!sub && m === 'DELETE') {
        if (a.status === 'ACTIVE') { send(400, { errorCode: 'E0000001', errorSummary: 'deactivate first' }); return true; }
        apps.delete(a.id); sendEmpty(204); return true;
      }
      if (sub === 'lifecycle/deactivate') { a.status = 'INACTIVE'; send(200, {}); return true; }
      if (sub === 'lifecycle/activate') { a.status = 'ACTIVE'; send(200, {}); return true; }
      if (sub && sub.startsWith('groups/') && m === 'PUT') { (appGroups.get(a.id) || appGroups.set(a.id, new Set()).get(a.id)).add(sub.slice(7)); send(200, {}); return true; }
      if (sub === 'grants' && m === 'GET') { send(200, grants.get(a.id)); return true; }
      if (sub === 'grants' && m === 'POST') {
        if (!body.issuer || !body.scopeId) { send(400, { errorCode: 'E0000001', errorSummary: 'issuer and scopeId required' }); return true; }
        if (grants.get(a.id).some(g => g.scopeId === body.scopeId)) { send(400, { errorCode: 'E0000001', errorSummary: 'grant exists' }); return true; }
        const g = { id: id('oag'), scopeId: body.scopeId, issuer: body.issuer, status: 'ACTIVE' }; grants.get(a.id).push(g); send(200, g); return true;
      }
    }

    r = p.match(/^\/oauth2\/v1\/clients\/([^/]+)\/roles$/);
    if (r) {
      const list = roles.get(r[1]) || [];
      if (m === 'GET') { send(200, { value: list }); return true; }
      if (m === 'POST') {
        if (list.some(x => x.type === body.type)) { send(409, { errorCode: 'E0000090', errorSummary: 'role exists' }); return true; }
        const role = { id: id('irb'), type: body.type }; list.push(role); roles.set(r[1], list); send(201, role); return true;
      }
    }
    send(404, { errorCode: 'E0000007', errorSummary: `Management mock does not implement ${m} ${p}` });
    return true;
  }

  return { handle, state: { groups, apps, grants, roles, appGroups, calls } };
}

module.exports = { createManagementMock };
