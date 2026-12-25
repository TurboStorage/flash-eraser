import test from 'node:test';
import assert from 'node:assert/strict';
import { linuxDeviceNumber, observeLinuxSwap } from '../../src/linux/linux-swap.js';

test('maps reported swap files and partitions to OS device numbers without reading their data', async () => {
  const seen=[]; const result=await observeLinuxSwap({readText:async()=> 'Filename Type Size Used Priority\n/swap\\040file file 10 0 -2\n/dev/sda1 partition 20 0 -3\n',statPath:async path=>{seen.push(path);return path.startsWith('/dev/')?{isBlockDevice:()=>true,rdev:0x801n}:{isBlockDevice:()=>false,isFile:()=>true,dev:0x800n};}});
  assert.deepEqual(seen,['/swap file','/dev/sda1']);assert.deepEqual(result.deviceNumbers,['8:0','8:1']);assert.equal(result.state,'observed');
  assert.equal(linuxDeviceNumber(0x210300n),'259:512');
});
test('missing and malformed swap observations remain unknown or partial', async () => {
  assert.equal((await observeLinuxSwap({readText:async()=>{throw Error('denied')}})).state,'unknown');
  assert.equal((await observeLinuxSwap({readText:async()=> 'bad header'})).state,'unknown');
  assert.equal((await observeLinuxSwap({readText:async()=> 'Filename Type Size Used Priority\n/swap file 10 0 -2',statPath:async()=>{throw Error('denied')}})).state,'partial');
});
