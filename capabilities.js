import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { discover } from './devices.js';
const run = promisify(execFile);

export function parseNvmeIdentify(stdout) {
  let data;
  try { data = JSON.parse(stdout); } catch { return { status:'unavailable', reason:'invalid-tool-output', source:'nvme-cli Identify Controller' }; }
  const value = data?.sanicap;
  if (!Number.isSafeInteger(value) || value < 0 || value > 0xffffffff) return { status:'unavailable', reason:'capability-field-unavailable', source:'nvme-cli Identify Controller' };
  return { status:'reported', source:'nvme-cli Identify Controller', rawSanitizeCapabilities:`0x${value.toString(16).padStart(8,'0')}`,
    notice:'Raw controller-reported field only. Method support, scope, accessibility and standards compliance have not been established.' };
}

// Identify only; no arbitrary opcode, sanitize, format, self-test or shell.
export async function queryLinuxNvmeCapabilities(path, dependencies = {}) {
  const { platform = process.platform, discoverDevices = discover, execute = run } = dependencies;
  if (platform !== 'linux') return { status:'unavailable', reason:'unsupported-platform', source:'nvme-cli Identify Controller' };
  if (typeof path !== 'string' || !path.startsWith('/dev/') || path.length > 4096) return { status:'unavailable', reason:'invalid-target', source:'nvme-cli Identify Controller' };
  let devices;
  try { devices = await discoverDevices(); } catch { return { status:'unavailable', reason:'discovery-failed', source:'nvme-cli Identify Controller' }; }
  const matches = devices.filter(d => d.path === path);
  if (matches.length !== 1 || String(matches[0].bus || '').toLowerCase() !== 'nvme') return { status:'unavailable', reason:'target-not-unique-or-not-reported-nvme', source:'nvme-cli Identify Controller' };
  for (const executable of ['/usr/sbin/nvme','/usr/bin/nvme']) {
    try { const {stdout} = await execute(executable, ['id-ctrl', path, '-o', 'json'], {timeout:15000,maxBuffer:1024*1024}); return parseNvmeIdentify(stdout); }
    catch (error) {
      if (error.code === 'ENOENT') continue;
      return { status:'unavailable', reason:error.killed ? 'timeout' : 'tool-or-permission-error', source:'nvme-cli Identify Controller' };
    }
  }
  return { status:'unavailable', reason:'tool-not-installed-at-supported-path', source:'nvme-cli Identify Controller' };
}
