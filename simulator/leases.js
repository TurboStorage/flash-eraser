import { randomUUID } from 'node:crypto';

// In-memory coordination fixture only; it provides no OS lock or cross-process safety.
export class FixtureLeases {
  #leases = new Map(); #now;
  constructor(now = () => Date.now()) { if (typeof now !== 'function') throw new TypeError('Invalid clock'); this.#now = now; }
  acquire(owner, resources, ttlMs = 5000) {
    if (typeof owner !== 'string' || !owner || owner.length > 256 || !Array.isArray(resources) || !resources.length || resources.length > 64 ||
        !resources.every(r => typeof r === 'string' && r && r.length <= 256) || new Set(resources).size !== resources.length ||
        !Number.isSafeInteger(ttlMs) || ttlMs < 1 || ttlMs > 30000) throw new TypeError('Invalid fixture lease');
    const now = this.#now(); if (!Number.isSafeInteger(now) || now < 0 || now + ttlMs > Number.MAX_SAFE_INTEGER) throw new Error('Invalid fixture clock');
    for (const [id, lease] of this.#leases) if (now < lease.issuedAt || now >= lease.expiresAt) this.#leases.delete(id);
    if (this.#leases.size >= 1024) throw new Error('Fixture lease limit reached');
    if ([...this.#leases.values()].some(lease => resources.some(r => lease.resources.includes(r)))) throw new Error('Fixture resource busy');
    const token = randomUUID(); this.#leases.set(token, { owner, resources: [...resources], issuedAt: now, expiresAt: now + ttlMs }); return token;
  }
  valid(token, owner, resources) {
    const lease = this.#leases.get(token), now = this.#now();
    return Boolean(lease && lease.owner === owner && Number.isSafeInteger(now) && now >= lease.issuedAt && now < lease.expiresAt &&
      Array.isArray(resources) && resources.length === lease.resources.length && new Set(resources).size === resources.length && resources.every(r => lease.resources.includes(r)));
  }
  release(token, owner) {
    const lease = this.#leases.get(token); if (!lease || lease.owner !== owner) return false;
    return this.#leases.delete(token);
  }
}
