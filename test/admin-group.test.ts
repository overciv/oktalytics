import { test } from 'node:test';
import assert from 'node:assert/strict';

process.env.OKTA_ADMIN_GROUP = 'oktalytics-admins';
process.env.DATABASE_URL = '';

const fakeHttp = (groups: string[], calls: string[] = []) => ({
  get: async (p: string) => { calls.push(p); return { data: groups.map(name => ({ profile: { name } })), link: null }; },
}) as any;

test('admin group membership grants admin and is cached in the session', async () => {
  const { isInAdminGroup } = await import('../src/auth');
  const calls: string[] = [];
  const req: any = { session: {} };
  assert.equal(await isInAdminGroup(req, fakeHttp(['Everyone', 'oktalytics-admins'], calls), '00u1'), true);
  assert.equal(await isInAdminGroup(req, fakeHttp([], calls), '00u1'), true, 'second call uses the cache');
  assert.equal(calls.length, 1);
  assert.match(calls[0], /\/api\/v1\/users\/00u1\/groups/);
});

test('non-members are not admins, and a different user bypasses another user\'s cache', async () => {
  const { isInAdminGroup } = await import('../src/auth');
  const req: any = { session: {} };
  assert.equal(await isInAdminGroup(req, fakeHttp(['Everyone', 'oktalytics-viewers']), '00u2'), false);
  assert.equal(await isInAdminGroup(req, fakeHttp(['oktalytics-admins']), '00u3'), true);
});

test('lookup failures fail closed and are not cached', async () => {
  const { isInAdminGroup } = await import('../src/auth');
  const req: any = { session: {} };
  const failing: any = { get: async () => { throw new Error('boom'); } };
  assert.equal(await isInAdminGroup(req, failing, '00u4'), false);
  assert.equal(req.session.adminCheck, undefined);
  assert.equal(await isInAdminGroup(req, fakeHttp(['oktalytics-admins']), '00u4'), true);
});

test('user id is URL-encoded in the lookup path', async () => {
  const { isInAdminGroup } = await import('../src/auth');
  const calls: string[] = [];
  await isInAdminGroup({ session: {} } as any, fakeHttp([], calls), '../../x?y');
  assert.ok(!calls[0].includes('../'));
});
