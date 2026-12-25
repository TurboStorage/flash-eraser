import test from 'node:test';
import assert from 'node:assert/strict';
import { parseNvmeIdentify, queryLinuxNvmeCapabilities } from '../../src/drives/capabilities.js';

test('NVMe field is raw and never becomes a support or completion claim', () => {
  const result = parseNvmeIdentify('{"sanicap":7}');
  assert.equal(result.rawSanitizeCapabilities,'0x00000007'); assert.match(result.notice,/not been established/);
  for (const value of ['{}','{"sanicap":-1}','{"sanicap":"7"}','invalid']) assert.equal(parseNvmeIdentify(value).status,'unavailable');
});
test('NVMe inquiry accepts only a unique OS-reported NVMe path and fixed identify arguments', async () => {
  let called=false;
  const deps={platform:'linux',discoverDevices:async()=>[{path:'/dev/fixture',bus:'nvme'}],execute:async(command,args)=>{called=true;assert.equal(command,'/usr/sbin/nvme');assert.deepEqual(args,['id-ctrl','/dev/fixture','-o','json']);return {stdout:'{"sanicap":1}'};}};
  assert.equal((await queryLinuxNvmeCapabilities('/dev/other',deps)).status,'unavailable'); assert.equal(called,false);
  assert.equal((await queryLinuxNvmeCapabilities('/dev/fixture',deps)).status,'reported'); assert.equal(called,true);
  assert.equal((await queryLinuxNvmeCapabilities('/dev/fixture',{...deps,discoverDevices:async()=>[{path:'/dev/fixture',bus:'usb'}]})).status,'unavailable');
});
