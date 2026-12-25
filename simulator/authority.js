import { randomUUID } from 'node:crypto';
import { evaluatePreflight } from './preflight.js';

// In-memory authorization fixture. Principals and grants are test data, not
// OS-authenticated identities, and these tokens cannot authorize real I/O.
export class SimulatedAuthority {
  #grants; #tokens = new Map(); #now;
  constructor(grants, now = () => Date.now()) {
    if (!Array.isArray(grants) || typeof now !== 'function') throw new TypeError('Invalid authority fixture');
    this.#grants = structuredClone(grants); this.#now = now;
  }
  issue(principal, plan, devices, ttlMs = 5000) {
    if (typeof principal !== 'string' || !principal || !Number.isSafeInteger(ttlMs) || ttlMs < 1 || ttlMs > 30000) throw new TypeError('Invalid fixture authorization');
    const preflight = evaluatePreflight(plan, devices);
    const granted = this.#grants.some(g => g.principal === principal && g.stableId === plan?.identity?.stableId && g.method === plan?.method && g.scope === plan?.scope);
    if (!granted || !preflight.eligibleForSimulation) throw new Error('Fixture authorization denied');
    const now = this.#now(); if (!Number.isSafeInteger(now) || now < 0 || now + ttlMs > Number.MAX_SAFE_INTEGER) throw new Error('Invalid fixture clock');
    for (const [key, issued] of this.#tokens) if (issued.expiresAt <= now || now < issued.issuedAt) this.#tokens.delete(key);
    if (this.#tokens.size >= 1024) throw new Error('Fixture token limit reached');
    const token = randomUUID();
    this.#tokens.set(token, { principal, plan: structuredClone(plan), issuedAt: now, expiresAt: now + ttlMs });
    return token;
  }
  consume(token, principal, plan, devices) {
    const issued = this.#tokens.get(token);
    // Consume on every attempt, including a failed one; no guessing retries.
    this.#tokens.delete(token);
    const now = this.#now();
    if (!issued || issued.principal !== principal || !Number.isSafeInteger(now) || now < issued.issuedAt || now >= issued.expiresAt ||
        JSON.stringify(issued.plan) !== JSON.stringify(plan) || !evaluatePreflight(plan, devices).eligibleForSimulation) {
      return { authorizedForSimulation: false };
    }
    return { authorizedForSimulation: true };
  }
}
