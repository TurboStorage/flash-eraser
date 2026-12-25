// Simulation boundary: this module owns its storage and never accepts a device handle.
import { randomUUID } from 'node:crypto';
import { evaluatePreflight } from './preflight.js';

const MAX_BLOCKS = 10000;
const METHODS = new Set(['simulated-overwrite', 'simulated-sanitize']);

// Faults are deterministic fixture inputs, not real hardware behavior.
export function runSimulation({ plan, inventory, beforeStartInventory = inventory, blocks = 32, physicalBlocks = blocks, fault = 'none' }) {
  if (!Number.isInteger(blocks) || blocks < 1 || blocks > MAX_BLOCKS ||
      !Number.isInteger(physicalBlocks) || physicalBlocks < 1 || physicalBlocks > blocks ||
      !['none', 'write-error', 'read-error', 'corruption', 'disconnect', 'timeout'].includes(fault)) {
    throw new TypeError('Invalid simulation fixture');
  }
  const result = { schemaVersion: 1, id: randomUUID(), simulated: true, method: plan?.method ?? null,
    status: 'blocked', preflight: evaluatePreflight(plan, inventory), events: [], coverage: { requested: blocks, written: 0, read: 0, mismatched: 0 },
    limitations: ['Simulation only; no device was accessed.', 'This result is not evidence of sanitization or real capacity.'] };
  const event = (stage, outcome) => result.events.push({ sequence: result.events.length, stage, outcome });
  event('preflight', result.preflight.eligibleForSimulation ? 'passed' : 'blocked');
  if (!result.preflight.eligibleForSimulation || !METHODS.has(plan.method)) return result;
  // A second independent fixture snapshot represents the last check before I/O.
  // Real systems also require authenticated policy enforcement and OS locks.
  result.recheck = evaluatePreflight(plan, beforeStartInventory);
  event('pre-start-recheck', result.recheck.eligibleForSimulation ? 'passed' : 'blocked');
  if (!result.recheck.eligibleForSimulation) return result;
  const data = new Map();
  event('execution', 'started');
  for (let i = 0; i < blocks; i++) {
    if (i === Math.floor(blocks / 2) && ['write-error', 'disconnect', 'timeout'].includes(fault)) {
      result.status = fault === 'write-error' ? 'failed' : 'interrupted';
      event('execution', fault); return result;
    }
    data.set(i % physicalBlocks, `block:${i}`); result.coverage.written++;
  }
  event('execution', 'completed');
  event('verification', 'started');
  for (let i = 0; i < blocks; i++) {
    if (fault === 'read-error' && i === Math.floor(blocks / 2)) {
      result.status = 'failed'; event('verification', 'read-error'); return result;
    }
    const observed = fault === 'corruption' && i === 0 ? 'corrupt' : data.get(i % physicalBlocks);
    result.coverage.read++;
    if (observed !== `block:${i}`) result.coverage.mismatched++;
  }
  if (result.coverage.mismatched) {
    result.status = 'failed'; event('verification', 'mismatch');
  } else {
    // Even a perfect fixture must never become a successful sanitization claim.
    result.status = 'unverified'; event('verification', 'fixture-consistent');
    event('validation', 'not-performed');
  }
  return result;
}

export function simulationReport(result) {
  if (!result || result.schemaVersion !== 1 || result.simulated !== true ||
      !['blocked', 'failed', 'interrupted', 'unverified'].includes(result.status) ||
      !Array.isArray(result.events) || !result.coverage) throw new TypeError('Invalid simulation result');
  return { title: 'SIMULATION — NOT A SANITIZATION CERTIFICATE', status: result.status,
    method: result.method, coverage: structuredClone(result.coverage), events: structuredClone(result.events),
    limitations: ['No physical device was accessed.', 'No sanitization, capacity or compliance claim can be made.'] };
}
