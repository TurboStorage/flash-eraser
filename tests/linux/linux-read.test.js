import test from 'node:test';
import assert from 'node:assert/strict';
import { inspectLinuxDevice } from '../../src/linux/linux-read.js';

const reference = { path:'/dev/fixture', serial:'s', reportedUniqueId:'id', model:'fixture', size:8192, kernelDeviceNumber:'8:0', logicalSector:1 };
function fixture({ failRead = false, changeAfter = false, block = true } = {}) {
  let reads = 0, discoveries = 0, buffer, closed = false, openMode;
  return {
    deps: { platform:'linux', discoverDevices:async()=>{ discoveries++; return [{...reference, serial:changeAfter && discoveries >= 3 ? 'changed' : 's'}]; },
      statPath:async()=>({isBlockDevice:()=>block,rdev:0x800n}), openDevice:async(_path, mode)=>{openMode=mode; return {stat:async()=>({isBlockDevice:()=>block,rdev:0x800n}),read:async(b,_offset,count)=>{buffer=b; reads++; if(failRead)throw Object.assign(new Error('fixture'),{code:'EIO'}); b.fill(0x5a); return {bytesRead:count};},close:async()=>{closed=true;}};} },
    state:()=>({reads,buffer,closed,openMode})
  };
}
test('bounded read fixture uses read-only mode and never returns or retains content', async () => {
  const f=fixture(); const result=await inspectLinuxDevice(reference,{length:8192,chunkSize:4096},f.deps);
  assert.deepEqual([result.status,result.readBytes,result.untestedBytes],['complete',8192,0]);
  assert.equal(f.state().openMode,'r'); assert.equal(f.state().closed,true); assert.ok(f.state().buffer.every(x=>x===0));
  assert.equal('data' in result,false); assert.match(result.notice,/does not establish capacity/);
});
test('diagnostic rejects invalid targets, changed identity, and non-block handles', async () => {
  const f=fixture(); assert.equal((await inspectLinuxDevice({...reference,path:'/dev/../other'},{},f.deps)).status,'blocked');
  assert.equal((await inspectLinuxDevice(reference,{length:1048577},f.deps)).status,'blocked');
  assert.equal((await inspectLinuxDevice({...reference,logicalSector:null},{length:8},f.deps)).status,'blocked');
  assert.equal((await inspectLinuxDevice({...reference,logicalSector:512},{length:513},f.deps)).status,'blocked');
  assert.equal((await inspectLinuxDevice(reference,{},fixture({block:false}).deps)).status,'blocked');
  const wrong=fixture(); wrong.deps.openDevice=async()=>({stat:async()=>({isBlockDevice:()=>true,rdev:0x801n}),close:async()=>{}});
  assert.equal((await inspectLinuxDevice(reference,{},wrong.deps)).status,'blocked');
  assert.equal((await inspectLinuxDevice(reference,{length:8},fixture({changeAfter:true}).deps)).status,'unverified');
});
test('read errors and cancellation preserve untested coverage', async () => {
  const failed=await inspectLinuxDevice(reference,{length:8},fixture({failRead:true}).deps);
  assert.equal(failed.status,'failed'); assert.equal(failed.untestedBytes,8); assert.equal(failed.errors[0].code,'EIO');
  const stopped=await inspectLinuxDevice(reference,{length:8,signal:AbortSignal.abort()},fixture().deps);
  assert.equal(stopped.status,'interrupted'); assert.equal(stopped.untestedBytes,8);
});
test('device-number check handles Linux major and minor fields beyond 8 bits', async () => {
  const f=fixture(), device={...reference,kernelDeviceNumber:'259:512'};
  f.deps.discoverDevices=async()=>[device];
  // Linux dev_t encoding for major 259, minor 512.
  const stat={isBlockDevice:()=>true,rdev:0x210300n};
  f.deps.statPath=async()=>stat;
  f.deps.openDevice=async()=>({stat:async()=>stat,read:async(_b,_o,n)=>({bytesRead:n}),close:async()=>{}});
  assert.equal((await inspectLinuxDevice(device,{length:8},f.deps)).status,'complete');
});
test('short or malformed reads never overstate coverage', async () => {
  const f=fixture(); let calls=0;
  f.deps.openDevice=async()=>({stat:async()=>({isBlockDevice:()=>true,rdev:0x800n}),read:async()=>({bytesRead:calls++ ? 0 : 2}),close:async()=>{}});
  const partial=await inspectLinuxDevice(reference,{length:8},f.deps);
  assert.deepEqual([partial.status,partial.readBytes,partial.untestedBytes],['incomplete',2,6]);
  const malformed=fixture(); malformed.deps.openDevice=async()=>({stat:async()=>({isBlockDevice:()=>true,rdev:0x800n}),read:async()=>({bytesRead:9}),close:async()=>{}});
  assert.equal((await inspectLinuxDevice(reference,{length:8},malformed.deps)).status,'failed');
});
