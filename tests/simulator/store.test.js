import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { makeFixtureJournal } from '../../simulator/audit.js';
import { saveFixtureJournal, loadFixtureJournal } from '../../simulator/store.js';

test('fixture journal survives reload and rejects altered or unsafe input', async () => {
  const dir = await mkdtemp(path.join(tmpdir(), 'flash-journal-'));
  try {
    const journal = makeFixtureJournal({ simulated: true, status: 'unverified', events: [{ sequence: 0, stage: 'preflight', outcome: 'passed' }] });
    const id = await saveFixtureJournal(dir, journal);
    assert.deepEqual(await loadFixtureJournal(dir, id), journal);
    await assert.rejects(loadFixtureJournal(dir, '../other'), /Invalid/);
    await assert.rejects(saveFixtureJournal(dir, { ...journal, terminalStatus: 'completed' }), /Invalid/);
    await writeFile(path.join(dir, `${id}.json`), '{"invalid":true}');
    await assert.rejects(loadFixtureJournal(dir, id), /Invalid/);
  } finally { await rm(dir, { recursive: true, force: true }); }
});
