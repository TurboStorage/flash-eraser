import test from 'node:test';
import assert from 'node:assert/strict';
import { SimulatedAuthority } from '../../simulator/authority.js';
const identity = { serial:'s', model:'fixture', stableId:'id', size:4096 };
const plan = { identity, scope:'fixture', method:'simulated-overwrite', confirmation:'s fixture simulated-overwrite' };
const device = { ...identity, scope:'fixture', system:false, boot:false, mounted:false, inUse:false, readOnly:false, shared:false, pagingActive:false, firmwareBusy:false, unaddressableRanges:false, scopeUncertain:false, capabilities:{ 'simulated-overwrite':{state:'supported-accessible',scope:'fixture'} } };
const grant = { principal:'operator', stableId:'id', scope:'fixture', method:'simulated-overwrite' };

test('fixture authorization is scoped, expires, and cannot be replayed', () => {
  let now=1000; const authority = new SimulatedAuthority([grant], () => now);
  assert.throws(() => authority.issue('other',plan,[device]),/denied/);
  let token=authority.issue('operator',plan,[device]);
  assert.equal(authority.consume(token,'operator',plan,[device]).authorizedForSimulation,true);
  assert.equal(authority.consume(token,'operator',plan,[device]).authorizedForSimulation,false);
  token=authority.issue('operator',plan,[device],100); now=1100;
  assert.equal(authority.consume(token,'operator',plan,[device]).authorizedForSimulation,false);
  token=authority.issue('operator',plan,[device],100); now=1099;
  assert.equal(authority.consume(token,'operator',plan,[device]).authorizedForSimulation,false);
});
test('fixture authorization is consumed on mismatch or changed device state', () => {
  const authority=new SimulatedAuthority([grant],()=>1000);
  let token=authority.issue('operator',plan,[device]);
  assert.equal(authority.consume(token,'other',plan,[device]).authorizedForSimulation,false);
  assert.equal(authority.consume(token,'operator',plan,[device]).authorizedForSimulation,false);
  token=authority.issue('operator',plan,[device]);
  assert.equal(authority.consume(token,'operator',plan,[{...device,mounted:true}]).authorizedForSimulation,false);
});
