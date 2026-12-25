import { randomUUID } from 'node:crypto';
import { lstat, open, readFile } from 'node:fs/promises';
import path from 'node:path';
import { validateFixtureJournal } from './audit.js';

// Fixture persistence for restart tests only. No authentication, directory
// fsync guarantee, append-only protection, protected key or external anchor.
const validId = id => typeof id === 'string' && /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(id);
async function checkedDirectory(directory) {
  if (typeof directory !== 'string' || !path.isAbsolute(directory)) throw new TypeError('Absolute fixture directory required');
  if (!(await lstat(directory)).isDirectory()) throw new Error('Fixture directory required');
}
export async function saveFixtureJournal(directory, journal) {
  if (!validateFixtureJournal(journal)) throw new TypeError('Invalid fixture journal');
  await checkedDirectory(directory);
  const id = randomUUID(), target = path.join(directory, `${id}.json`);
  const content = JSON.stringify(journal);
  if (Buffer.byteLength(content) > 65536) throw new RangeError('Fixture journal too large');
  const handle = await open(target, 'wx', 0o600);
  try { await handle.writeFile(content, 'utf8'); await handle.sync(); } finally { await handle.close(); }
  return id;
}
export async function loadFixtureJournal(directory, id) {
  if (!validId(id)) throw new TypeError('Invalid fixture journal ID');
  await checkedDirectory(directory);
  const target = path.join(directory, `${id}.json`);
  const info = await lstat(target);
  if (!info.isFile() || info.size > 65536) throw new Error('Invalid fixture journal file');
  const journal = JSON.parse(await readFile(target, 'utf8'));
  if (!validateFixtureJournal(journal)) throw new Error('Invalid fixture journal');
  return journal;
}
