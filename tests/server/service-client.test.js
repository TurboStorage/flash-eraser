import { listenSafe } from '../../src/server/listen-safe.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import { randomUUID } from 'node:crypto';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { callService, encodeFrame, decodeFrame, defaultServiceEndpoint } from '../../src/server/service-client.js';
import { createServer } from '../../src/server/server.js';

test('service-client enforces finite ops and frame bounds', async () => {
  await assert.rejects(callService('arbitrary-ioctl', {}), RangeError);
  assert.equal(defaultServiceEndpoint('win32'), '\\\\.\\pipe\\FlashEraserService');
  assert.equal(defaultServiceEndpoint('linux'), '/run/flash-eraser/service.sock');

  const f = encodeFrame({ schemaVersion: 1, requestId: 'r1', op: 'ping' });
  assert.deepEqual(decodeFrame(f), { schemaVersion: 1, requestId: 'r1', op: 'ping' });
  assert.throws(() => decodeFrame(Buffer.from([0, 0, 0, 0])), RangeError);
});

test('service-client round-trips framed IPC over local pipe/socket and handles unavailable service', async () => {
  const endpoint = process.platform === 'win32'
    ? `\\\\.\\pipe\\FlashEraserTest-${randomUUID()}`
    : path.join(tmpdir(), `fe-svc-${randomUUID()}.sock`);

  const srv = net.createServer((sock) => {
    let buf = Buffer.alloc(0);
    sock.on('data', (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      const req = decodeFrame(buf);
      if (!req) return;
      sock.write(encodeFrame({
        schemaVersion: 1,
        requestId: req.requestId,
        ok: true,
        data: { service: 'flash-eraser-service', echoOp: req.op },
      }));
    });
  });
  await new Promise((r) => srv.listen(endpoint, r));
  try {
    const res = await callService('ping', {}, { endpoint });
    assert.equal(res.available, true);
    assert.equal(res.ok, true);
    assert.equal(res.data.echoOp, 'ping');
  } finally {
    await new Promise((r) => srv.close(r));
  }

  const down = await callService('ping', {}, { endpoint, timeoutMs: 500 });
  assert.equal(down.available, false);
});

test('server /api/service/status is header-gated and delegates to serviceClient', async () => {
  const server = createServer({
    discoverDevices: async () => [],
    serviceClient: { ping: async () => ({ available: true, ok: true, data: { service: 'flash-eraser-service' } }) },
  });
  await listenSafe(server);
  const base = `http://127.0.0.1:${server.address().port}`;
  try {
    assert.equal((await fetch(`${base}/api/service/status`)).status, 403);
    const r = await fetch(`${base}/api/service/status`, { headers: { 'X-Flash-Eraser-Request': 'service' } });
    assert.equal(r.status, 200);
    const body = await r.json();
    assert.equal(body.available, true);
    assert.equal(body.data.service, 'flash-eraser-service');
  } finally {
    server.close();
  }
});
