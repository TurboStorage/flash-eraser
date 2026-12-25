// Memory-only read diagnostics. A fixture is data, never a path or handle.
export function inspectReadFixture({ blocks, unreadable = [], transientFailures = {}, disconnectAt = null, maxRetries = 1 }) {
  if (!Array.isArray(blocks) || blocks.length > 10000 || !blocks.every(x => typeof x === 'string') ||
      !Array.isArray(unreadable) || !unreadable.every(x => Number.isInteger(x) && x >= 0 && x < blocks.length) ||
      !(disconnectAt === null || (Number.isInteger(disconnectAt) && disconnectAt >= 0 && disconnectAt < blocks.length)) ||
      !Number.isInteger(maxRetries) || maxRetries < 0 || maxRetries > 3 || !transientFailures || typeof transientFailures !== 'object' || Array.isArray(transientFailures) ||
      !Object.entries(transientFailures).every(([key, count]) => /^(0|[1-9]\d*)$/.test(key) && Number(key) < blocks.length && Number.isInteger(count) && count >= 0 && count <= 4)) throw new TypeError('Invalid diagnostic fixture');
  const bad = new Set(unreadable);
  const result = { simulated: true, status: 'complete', requestedBlocks: blocks.length, attemptedBlocks: 0,
    readBlocks: 0, failedBlocks: 0, retries: 0, untestedBlocks: 0, errors: [] };
  for (let i = 0; i < blocks.length; i++) {
    if (i === disconnectAt) { result.status = 'interrupted'; result.errors.push({ block: i, type: 'disconnect' }); break; }
    result.attemptedBlocks++;
    const failures = bad.has(i) ? maxRetries + 1 : (transientFailures[i] || 0);
    const retries = Math.min(failures, maxRetries); result.retries += retries;
    if (failures > maxRetries) {
      result.failedBlocks++; result.errors.push({ block: i, type: 'read-error', attempts: maxRetries + 1 });
    } else {
      result.readBlocks++;
      if (failures) result.errors.push({ block: i, type: 'recovered-read-error', attempts: failures + 1 });
    }
  }
  result.untestedBlocks = result.requestedBlocks - result.attemptedBlocks;
  if (result.status === 'complete' && result.failedBlocks) result.status = 'errors';
  return result;
}
