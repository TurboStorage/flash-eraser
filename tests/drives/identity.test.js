import test from 'node:test';
import assert from 'node:assert/strict';
import { observeIdentity } from '../../src/drives/identity.js';
test('identity observations preserve source, time and unknown values', () => {
  const result=observeIdentity({path:'/fixture',model:'fixture',serial:null,size:4096,source:'fixture'},'2026-11-21T00:00:00Z');
  assert.deepEqual(result.values.serial,{state:'unknown',value:null,source:'fixture',observedAt:'2026-11-21T00:00:00Z'});
  assert.equal(result.values.size.value,4096);assert.match(result.notice,/not authenticated/);
  assert.throws(()=>observeIdentity({source:'fixture'},'invalid'),/Invalid/);
});
