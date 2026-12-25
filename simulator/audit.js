import { createHash } from 'node:crypto';

// Test-only journal. Hashes detect changes to a supplied chain, but do not prove
// origin or prevent replacement or truncation without an independent anchor.
const digest = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');
const stages = new Set(['preflight', 'pre-start-recheck', 'execution', 'verification', 'validation']);
export function makeFixtureJournal(result) {
  if (result?.simulated !== true || !Array.isArray(result.events) || result.events.length > 100 ||
      !['blocked', 'failed', 'interrupted', 'unverified'].includes(result.status)) throw new TypeError('Invalid fixture result');
  let previous = 'fixture-genesis';
  const entries = result.events.map((event, sequence) => {
    if (event.sequence !== sequence || !stages.has(event.stage) || typeof event.outcome !== 'string' || event.outcome.length > 100) throw new TypeError('Invalid fixture event');
    const payload = { sequence, stage: event.stage, outcome: event.outcome, previous };
    const hash = digest(payload); previous = hash;
    return { ...payload, hash };
  });
  return { schemaVersion: 1, simulated: true, entries, terminalStatus: result.status, head: digest({ previous, terminalStatus: result.status }) };
}
export function validateFixtureJournal(journal) {
  if (journal?.schemaVersion !== 1 || journal.simulated !== true || !Array.isArray(journal.entries) || journal.entries.length > 100 ||
      !['blocked', 'failed', 'interrupted', 'unverified'].includes(journal.terminalStatus)) return false;
  let previous = 'fixture-genesis';
  for (const [sequence, entry] of journal.entries.entries()) {
    if (!entry || entry.sequence !== sequence || !stages.has(entry.stage) || typeof entry.outcome !== 'string' || entry.outcome.length > 100 || entry.previous !== previous) return false;
    const hash = digest({ sequence, stage: entry.stage, outcome: entry.outcome, previous });
    if (entry.hash !== hash) return false;
    previous = hash;
  }
  return journal.head === digest({ previous, terminalStatus: journal.terminalStatus });
}
