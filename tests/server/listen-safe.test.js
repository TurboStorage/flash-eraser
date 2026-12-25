import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { listenSafe, FETCH_BAD_PORTS, LISTEN_RETRIES } from '../../src/server/listen-safe.js';

// A fake server: each listen(0, host, cb) takes the next port from `ports`; close(cb) counts. No socket is opened.
function fakeServer(ports) {
  const s = {
    left: [...ports], port: null, listens: [], closes: 0,
    listen(port, host, cb) { s.listens.push({ port, host }); s.port = s.left.shift(); cb(); },
    address() { return { port: s.port }; },
    close(cb) { s.closes++; s.port = null; cb(); },
  };
  return s;
}

test('listenSafe closes and listens again while the OS hands out a Fetch bad port, then keeps the first good one', async () => {
  const s = fakeServer([6000, 6665, 41234]);
  const port = await listenSafe(s);
  assert.equal(port, 41234);
  assert.equal(s.port, 41234, 'the good server stays listening');
  assert.equal(s.listens.length, 3, 'listened three times');
  assert.equal(s.closes, 2, 'closed each bad port before retrying');
  assert.deepEqual(s.listens[0], { port: 0, host: '127.0.0.1' }, 'asks the OS for port 0 on loopback');
});

test('listenSafe keeps a port that is not on the list at the first try', async () => {
  const s = fakeServer([41234]);
  assert.equal(await listenSafe(s), 41234);
  assert.equal(s.listens.length, 1);
  assert.equal(s.closes, 0);
});

test('listenSafe gives up after 20 retries (21 listens) when every port is a bad port, and leaves nothing listening', async () => {
  const s = fakeServer(new Array(LISTEN_RETRIES + 5).fill(6000));
  await assert.rejects(() => listenSafe(s), /fetch bad port 6000/);
  assert.equal(s.listens.length, LISTEN_RETRIES + 1);
  assert.equal(s.closes, LISTEN_RETRIES + 1);
  assert.equal(s.port, null);
});

test('FETCH_BAD_PORTS is the 83-row Fetch spec table (section 2.9 Port blocking) and does not flag ordinary ports', () => {
  assert.equal(FETCH_BAD_PORTS.size, 83);
  for (const p of [0, 6000, 6665, 6666, 6667, 6668, 6669, 6697, 10080, 4190, 6566, 6679]) assert.ok(FETCH_BAD_PORTS.has(p), String(p));
  for (const p of [8080, 3000, 41234, 49152]) assert.ok(!FETCH_BAD_PORTS.has(p), String(p));
});

test('listenSafe on a real HTTP server returns the port the server is on, and fetch can reach it', async () => {
  const server = http.createServer((req, res) => res.end('ok'));
  const port = await listenSafe(server);
  try {
    assert.equal(server.address().port, port);
    assert.ok(!FETCH_BAD_PORTS.has(port));
    const r = await fetch(`http://127.0.0.1:${port}/`);
    assert.equal(await r.text(), 'ok');
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});
