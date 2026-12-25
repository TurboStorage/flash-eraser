import test from 'node:test';
import assert from 'node:assert/strict';
import { parseSmartctl, parseWindowsReliability, queryLinuxHealth } from '../../src/drives/health.js';

test('SMART data is labeled reported and is not an inferred health score', () => {
  const output = JSON.stringify({ smartctl: { exit_status: 0 }, smart_status: { passed: true }, temperature: { current: 31 }, power_on_time: { hours: 123 }, nvme_smart_health_information_log: { media_errors: 2, unsafe_shutdowns: 3, critical_warning: 0 } });
  const result = parseSmartctl(output, 0);
  assert.equal(result.status, 'reported'); assert.equal(result.reportedOverallHealth, 'passed'); assert.equal(result.temperatureCelsius, 31); assert.equal(result.mediaErrors,2); assert.equal(result.criticalWarning,0);
  assert.match(result.notice, /not a capacity or sanitization test/);
});
test('Windows reliability observations preserve missing or unavailable values', () => {
  const result = parseWindowsReliability('{"status":"reported","temperature":35,"powerOnHours":null,"wearPercent":2}');
  assert.equal(result.temperatureCelsius, 35); assert.equal(result.powerOnHours, null); assert.equal(result.wearPercent, 2);
  assert.equal(parseWindowsReliability('{"status":"unavailable","reason":"counter-unavailable"}').status, 'unavailable');
  assert.equal(parseWindowsReliability('{}').reason, 'invalid-tool-output');
});
test('tool errors, malformed data and absent health cannot appear as a clean result', () => {
  assert.equal(parseSmartctl('broken', 0).status, 'unavailable');
  assert.equal(parseSmartctl('{"smartctl":{"exit_status":0}}', 2).status, 'unavailable');
  const partial = parseSmartctl('{"smartctl":{"exit_status":2}}', 2);
  assert.equal(partial.status, 'partial-or-error'); assert.equal(partial.reportedOverallHealth, 'unknown');
});
test('Linux health adapter uses only a fixed read-only argument list for a discovered target', async () => {
  let called = false;
  const deps = { platform:'linux', discoverDevices:async()=>[{path:'/dev/fixture'}], execute:async(command,args,options)=>{called=true; assert.equal(command,'/usr/sbin/smartctl'); assert.deepEqual(args,['--json','--info','--health','--attributes','--nocheck=standby','/dev/fixture']); assert.equal(options.timeout,15000); return {stdout:'{"smartctl":{"exit_status":0}}'};} };
  assert.equal((await queryLinuxHealth('/dev/other',deps)).reason,'target-not-unique'); assert.equal(called,false);
  assert.equal((await queryLinuxHealth('/dev/fixture',deps)).status,'reported'); assert.equal(called,true);
  const denied = {...deps, execute:async()=>{throw Object.assign(new Error('denied'),{code:2,stdout:'{"smartctl":{"exit_status":2}}'});}};
  assert.equal((await queryLinuxHealth('/dev/fixture',denied)).status,'partial-or-error');
  const timeout = {...deps, execute:async()=>{throw Object.assign(new Error('timeout'),{killed:true,stdout:'{"smartctl":{"exit_status":0}}'});}};
  assert.equal((await queryLinuxHealth('/dev/fixture',timeout)).reason,'timeout');
});
