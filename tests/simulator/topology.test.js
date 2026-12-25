import test from 'node:test';
import assert from 'node:assert/strict';
import { assessFixtureTopology } from '../../simulator/topology.js';
const node = (id, parents = [], extra = {}) => ({ id, parents, system:false, boot:false, mounted:false, inUse:false, shared:false, readOnly:false, pagingActive:false, firmwareBusy:false, unaddressableRanges:false, scopeUncertain:false, ...extra });

test('mounted descendant blocks a fixture disk even when the disk itself appears clear', () => {
  const result = assessFixtureTopology([node('disk'),node('partition',['disk'],{mounted:true})], 'disk');
  assert.equal(result.safeForSimulation,false); assert.ok(result.reasons.includes('partition:mounted-blocked'));
  assert.ok(assessFixtureTopology([node('disk'),node('partition',['disk'],{pagingActive:true})],'disk').reasons.includes('partition:pagingActive-blocked'));
  assert.ok(assessFixtureTopology([node('disk'),node('partition',['disk'],{scopeUncertain:null})],'disk').reasons.includes('partition:scopeUncertain-unknown'));
});
test('unknown state, multiple parents, missing nodes and cycles fail closed', () => {
  assert.equal(assessFixtureTopology([node('disk'),node('p',['disk'],{inUse:null})],'disk').safeForSimulation,false);
  assert.equal(assessFixtureTopology([node('disk'),node('other'),node('volume',['disk','other'])],'disk').safeForSimulation,false);
  assert.equal(assessFixtureTopology([node('disk',['missing'])],'disk').safeForSimulation,false);
  assert.equal(assessFixtureTopology([node('disk',['p']),node('p',['disk'])],'disk').safeForSimulation,false);
  assert.equal(assessFixtureTopology([node('disk'),node('disk')],'disk').safeForSimulation,false);
});
test('isolated complete fixture graph passes only the simulated graph screen', () => {
  assert.deepEqual(assessFixtureTopology([node('disk'),node('partition',['disk'])],'disk'),{safeForSimulation:true,affected:['disk','partition'],reasons:[]});
});
