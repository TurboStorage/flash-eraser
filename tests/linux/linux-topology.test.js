import test from 'node:test';
import assert from 'node:assert/strict';
import { readLinuxBlockLinks } from '../../src/linux/linux-topology.js';

test('sysfs topology preserves unknown and empty lists separately', async () => {
  const seen = [];
  const result = await readLinuxBlockLinks('8:0', async path => { seen.push(path); if (path.endsWith('/holders')) return ['dm-1','dm-0']; throw Object.assign(new Error('denied'), { code:'EACCES' }); });
  assert.deepEqual(result.holders,['dm-0','dm-1']); assert.equal(result.slaves,null); assert.equal(result.complete,false);
  assert.deepEqual(seen.sort(),['/sys/dev/block/8:0/holders','/sys/dev/block/8:0/slaves']);
  const empty = await readLinuxBlockLinks('8:0', async () => []); assert.deepEqual(empty.holders,[]);
});
test('sysfs topology rejects paths and malformed directory data', async () => {
  await assert.rejects(readLinuxBlockLinks('../../dev/x'), /Invalid/);
  assert.equal((await readLinuxBlockLinks('8:0', async () => ['../bad'])).holders,null);
});
