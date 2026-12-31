import test from 'node:test';
import assert from 'node:assert/strict';
import { config, localLoginBypass } from '../src/config';

test('login bypass: off by default, localhost only when enabled', () => {
  const c = config as any;
  const saved = [c.disableLoginLocalhost, c.appBaseUrl];
  try {
    c.disableLoginLocalhost = false; c.appBaseUrl = 'https://example.com';
    assert.equal(localLoginBypass(), false);
    c.disableLoginLocalhost = true; c.appBaseUrl = 'http://localhost:3000';
    assert.equal(localLoginBypass(), true);
    c.appBaseUrl = 'http://127.0.0.1:3000';
    assert.equal(localLoginBypass(), true);
    c.appBaseUrl = 'https://dash.example.com';
    assert.throws(() => localLoginBypass(), /only allowed/);
    c.appBaseUrl = 'http://localhost.evil.com';
    assert.throws(() => localLoginBypass(), /only allowed/);
  } finally { [c.disableLoginLocalhost, c.appBaseUrl] = saved; }
});
