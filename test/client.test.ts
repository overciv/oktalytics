import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import type { AddressInfo } from 'net';
import { OktaHttp, StaticTokenProvider, throttleWaitMs } from '../src/okta/client';

test('a dropped connection is retried', async () => {
  let calls = 0;
  const srv = http.createServer((req, res) => {
    if (++calls === 1) return void req.socket.destroy();
    res.setHeader('Content-Type', 'application/json');
    res.end('[1]');
  });
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', () => r()));
  const client = new OktaHttp(new StaticTokenProvider('t'), `http://127.0.0.1:${(srv.address() as AddressInfo).port}`);
  const r = await client.get('/x');
  assert.deepEqual(r.data, [1]);
  assert.equal(calls, 2);
  srv.closeAllConnections();
  srv.close();
});

test('the collector waits for the next window once it has used its share of the rate limit', () => {
  const now = 1_000_000_000_000;
  const h = (remaining: number) => new Headers({ 'x-rate-limit-limit': '120', 'x-rate-limit-remaining': String(remaining), 'x-rate-limit-reset': String(now / 1000 + 10) });
  assert.equal(throttleWaitMs(h(61), 50, now), 0);
  assert.equal(throttleWaitMs(h(60), 50, now), 10_500);
  assert.equal(throttleWaitMs(h(0), 100, now), 0, 'throttling off');
  assert.equal(throttleWaitMs(new Headers(), 50, now), 0, 'no headers');
});
