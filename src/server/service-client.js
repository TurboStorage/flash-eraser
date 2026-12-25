// Typed IPC client for Flash Eraser's Rust privileged service (flash-eraser-service).
// Connects over Windows named pipe (\\.\pipe\FlashEraserService) or Linux Unix socket
// (/run/flash-eraser/service.sock) using 4-byte LE length-prefixed JSON frames.

import net from 'node:net';
import { randomUUID } from 'node:crypto';

export const SERVICE_SCHEMA_VERSION = 1;
export const MAX_MESSAGE_BYTES = 1024 * 1024;
export const ALLOWED_SERVICE_OPS = Object.freeze([
  'ping',
  'links',
  'mounts',
  'temp',
  'disk-perf',
  'plan-erase',
  'confirm-and-start',
  'job-status',
  'list-jobs',
  'verify-cert',
]);

export function defaultServiceEndpoint(platform = process.platform) {
  if (platform === 'win32') return '\\\\.\\pipe\\FlashEraserService';
  if (platform === 'linux') return '/run/flash-eraser/service.sock';
  return null;
}

export function encodeFrame(obj) {
  const payload = Buffer.from(JSON.stringify(obj), 'utf8');
  if (payload.length === 0 || payload.length > MAX_MESSAGE_BYTES) {
    throw new RangeError(`frame size out of bounds: ${payload.length}`);
  }
  const out = Buffer.allocUnsafe(4 + payload.length);
  out.writeUInt32LE(payload.length, 0);
  payload.copy(out, 4);
  return out;
}

export function decodeFrame(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 4) return null;
  const len = buf.readUInt32LE(0);
  if (len === 0 || len > MAX_MESSAGE_BYTES) throw new RangeError(`invalid frame length: ${len}`);
  if (buf.length < 4 + len) return null;
  return JSON.parse(buf.subarray(4, 4 + len).toString('utf8'));
}

export function callService(
  op,
  params = {},
  {
    platform = process.platform,
    endpoint = defaultServiceEndpoint(platform),
    timeoutMs = 5000,
    connect = net.connect,
  } = {},
) {
  if (!ALLOWED_SERVICE_OPS.includes(op)) {
    return Promise.reject(new RangeError(`disallowed service op: ${op}`));
  }
  if (!endpoint) {
    return Promise.resolve({ available: false, reason: 'unsupported-platform' });
  }
  const requestId = randomUUID();
  const frame = encodeFrame({ schemaVersion: SERVICE_SCHEMA_VERSION, requestId, op, ...params });

  return new Promise((resolve) => {
    let settled = false;
    let buf = Buffer.alloc(0);
    const done = (res) => {
      if (settled) return;
      settled = true;
      try { sock.destroy(); } catch { }
      resolve(res);
    };

    const sock = connect(endpoint);
    const timer = setTimeout(() => done({ available: false, reason: 'timeout' }), timeoutMs);

    sock.on('connect', () => sock.write(frame));
    sock.on('data', (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      if (buf.length > MAX_MESSAGE_BYTES + 4) {
        clearTimeout(timer);
        done({ available: false, reason: 'oversized-response' });
        return;
      }
      try {
        const msg = decodeFrame(buf);
        if (!msg) return;
        clearTimeout(timer);
        if (msg.schemaVersion !== SERVICE_SCHEMA_VERSION || msg.requestId !== requestId) {
          done({ available: false, reason: 'invalid-response-envelope' });
          return;
        }
        done({ available: true, ok: Boolean(msg.ok), data: msg.data ?? null, error: msg.error ?? null });
      } catch (e) {
        clearTimeout(timer);
        done({ available: false, reason: e.message });
      }
    });
    sock.on('error', (e) => {
      clearTimeout(timer);
      done({ available: false, reason: e.code || e.message || 'connect-failed' });
    });
  });
}

export function createServiceClient(opts = {}) {
  return {
    ping: () => callService('ping', {}, opts),
    listJobs: () => callService('list-jobs', {}, opts),
    jobStatus: (jobId) => callService('job-status', { jobId }, opts),
    verifyCert: (certJson) => callService('verify-cert', { certJson }, opts),
  };
}
