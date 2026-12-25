import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import vm from 'node:vm';

test('refresh clears the prior selection and discovery errors clear its details', async () => {
  const elements = new Map();
  const element = () => ({ textContent: '', className: '', disabled: false, children: [], setAttribute(name,value) { this[name]=value; }, append(...nodes) { this.children.push(...nodes); }, replaceChildren() { this.children = []; }, addEventListener(name, fn) { this[name] = fn; } });
  const document = { querySelector(selector) { if (!elements.has(selector)) elements.set(selector, element()); return elements.get(selector); }, createElement: element };
  let response = { ok: true, json: async () => ({ devices: [{ id: 'disk-1', model: 'First', path: '/dev/example', size: 1000 }] }) };
  const context = vm.createContext({ document, fetch: async () => response });
  vm.runInContext(await readFile(new URL('../../ui/app.js', import.meta.url), 'utf8'), context);
  await new Promise(resolve => setImmediate(resolve));
  assert.match(vm.runInContext('capacity(4096)', context), /bytes/);
  assert.equal(vm.runInContext("display('a\\u202eb')", context), 'a�b');
  const originalButton = elements.get('#devices').children[0]; originalButton.click();
  assert.equal(elements.get('#devices').children[0], originalButton);
  assert.equal(elements.get('#devices').children[0]['aria-pressed'], 'true');
  assert.equal(elements.get('#detail').children[0].textContent, 'First');
  response = { ok: false, json: async () => ({ error: 'discovery failed' }) };
  await elements.get('#refresh').click();
  assert.equal(elements.get('#detail').textContent, 'Device information unavailable');
  assert.equal(elements.get('#devices').children.length, 0);
  assert.equal(elements.get('#count').textContent, '—');
  assert.equal(elements.get('#export').disabled, true);
});

test('inventory export is labeled and contains only the selected snapshot', async () => {
  const elements = new Map(); let downloaded, content, revoked = false;
  const element = () => ({ textContent: '', disabled: false, children: [], setAttribute(name,value) { this[name]=value; }, append(...nodes) { this.children.push(...nodes); }, replaceChildren() { this.children = []; }, addEventListener(name, fn) { this[name] = fn; }, click() { downloaded = this.download; } });
  const document = { querySelector(selector) { if (!elements.has(selector)) elements.set(selector, element()); return elements.get(selector); }, createElement: element };
  class BlobFixture { constructor(parts) { content = parts.join(''); } }
  const fetch = async url => url === '/api/devices' ? { ok: true, json: async () => ({ snapshotId: 'snapshot', observedAt: '2026-11-21T00:00:00Z', devices: [{ id: 'fixture', model: 'Fixture', path: '/fixture', volumes: null }] }) } : { ok: true, json: async () => ({ health: { status: 'unavailable', reason: 'counter-unavailable' } }) };
  const context = vm.createContext({ document, Blob: BlobFixture, URL: { createObjectURL() { return 'blob:fixture'; }, revokeObjectURL() { revoked = true; } }, setTimeout: fn => fn(), fetch, encodeURIComponent });
  vm.runInContext(await readFile(new URL('../../ui/app.js', import.meta.url), 'utf8'), context);
  await new Promise(resolve => setImmediate(resolve));
  elements.get('#devices').children[0].click(); await elements.get('#health').click(); elements.get('#export').click();
  const report = JSON.parse(content);
  assert.equal(downloaded, 'flash-eraser-inventory.json'); assert.equal(report.kind, 'read-only-inventory');
  assert.match(report.notice, /Not a sanitization certificate/); assert.equal(report.device.model, 'Fixture'); assert.equal(report.observedAt, '2026-11-21T00:00:00Z'); assert.equal(report.health.status, 'unavailable'); assert.equal(revoked, true);
});
test('health results do not follow selection to a different device', async () => {
  const elements = new Map(); let finishHealth;
  const element = () => ({ textContent: '', disabled: false, children: [], setAttribute(name,value) { this[name]=value; }, append(...nodes) { this.children.push(...nodes); }, replaceChildren() { this.children = []; }, addEventListener(name, fn) { this[name] = fn; } });
  const document = { querySelector(selector) { if (!elements.has(selector)) elements.set(selector, element()); return elements.get(selector); }, createElement: element };
  const fetch = async url => url === '/api/devices' ? { ok: true, json: async () => ({ snapshotId: 'fixture', devices: [{ id: 'first', model: 'First' }, { id: 'second', model: 'Second' }] }) } : new Promise(resolve => { finishHealth = resolve; });
  const context = vm.createContext({ document, fetch, encodeURIComponent });
  vm.runInContext(await readFile(new URL('../../ui/app.js', import.meta.url), 'utf8'), context);
  await new Promise(resolve => setImmediate(resolve)); elements.get('#devices').children[0].click();
  const pending = elements.get('#health').click(); elements.get('#devices').children[1].click();
  finishHealth({ ok: true, json: async () => ({ health: { status: 'reported', source: 'fixture', notice: 'first device' } }) }); await pending;
  assert.equal(elements.get('#health-result').textContent, '');
});
test('NVMe info shows capabilities and a dry-run plan without sending anything', async () => {
  const elements = new Map(); let exported;
  const element = () => ({ textContent:'',disabled:false,children:[],setAttribute(){},append(...n){this.children.push(...n)},replaceChildren(){this.children=[]},addEventListener(n,f){this[n]=f},click(){} });
  const document={querySelector(s){if(!elements.has(s))elements.set(s,element());return elements.get(s)},createElement:element};
  const fetch=async url=>url==='/api/devices'?{ok:true,json:async()=>({snapshotId:'fixture',devices:[{id:'id',model:'Fixture',bus:'NVMe'}]})}:{ok:true,json:async()=>({nvme:{status:'reported',identifyController:{model:'Fixture',firmware:'F1',version:'2.0.0',namespaces:1,sanicap:{cryptoErase:true,blockErase:false,overwrite:false},oacs:{formatNvm:true,securitySendReceive:false},fna:{cryptoEraseSupported:false,formatAllNamespaces:true}},logs:{},errors:{},erasePlan:{recommended:null,methods:[{label:'Sanitize: crypto erase',available:false,blockers:['This is the running system or boot disk.']}]}}})};
  const context=vm.createContext({document,fetch,encodeURIComponent,Blob:class{constructor(parts){exported=parts.join('')}},URL:{createObjectURL:()=> 'blob:fixture',revokeObjectURL(){}},setTimeout:fn=>fn()});vm.runInContext(await readFile(new URL('../../ui/app.js',import.meta.url),'utf8'),context);await new Promise(resolve=>setImmediate(resolve));
  elements.get('#devices').children[0].click();await elements.get('#capabilities').click();
  assert.match(elements.get('#capabilities-result').textContent,/Sanitize support: cryptoErase/);assert.match(elements.get('#capabilities-result').textContent,/dry run, nothing sent/);assert.match(elements.get('#capabilities-result').textContent,/blocked: This is the running system/);
  elements.get('#export').click();assert.equal(JSON.parse(exported).capabilities.identifyController.model,'Fixture');
});
test('readable inventory report escapes device text and forbids scripts', async () => {
  const elements=new Map();let exported,filename;
  const element=()=>({textContent:'',disabled:false,children:[],setAttribute(){},append(...n){this.children.push(...n)},replaceChildren(){this.children=[]},addEventListener(n,f){this[n]=f},click(){filename=this.download}});
  const document={querySelector(s){if(!elements.has(s))elements.set(s,element());return elements.get(s)},createElement:element};
  const fetch=async()=>({ok:true,json:async()=>({devices:[{id:'fixture',model:'<img src=x onerror=alert(1)>',size:4096}]})});
  const context=vm.createContext({document,fetch,Blob:class{constructor(parts){exported=parts.join('')}},URL:{createObjectURL:()=> 'blob:fixture',revokeObjectURL(){}},setTimeout:fn=>fn()});
  vm.runInContext(await readFile(new URL('../../ui/app.js',import.meta.url),'utf8'),context);await new Promise(resolve=>setImmediate(resolve));
  elements.get('#devices').children[0].click();elements.get('#readable-report').click();
  assert.equal(filename,'flash-eraser-inventory.html');assert.match(exported,/Not a sanitization certificate/);assert.match(exported,/&lt;img/);assert.doesNotMatch(exported,/<img src=/);assert.match(exported,/default-src 'none'/);
});

test('power states read as a table a person can follow: type, power in W or mW, wake-up time, speed rank, current state', async () => {
  const element = () => ({ textContent: '', className: '', disabled: false, children: [], setAttribute() {}, append(...n) { this.children.push(...n); }, replaceChildren() { this.children = []; }, addEventListener() {} });
  const document = { querySelector: () => element(), createElement: element };
  const context = vm.createContext({ document, fetch: async () => ({ ok: true, json: async () => ({ devices: [] }) }) });
  vm.runInContext(await readFile(new URL('../../ui/app.js', import.meta.url), 'utf8'), context);
  const st = (state, maxWatts, nonOperational, entryLatencyUs, exitLatencyUs, rank, extra = {}) => ({ state, maxWatts, nonOperational, entryLatencyUs, exitLatencyUs, relativeRead: { throughput: rank, latency: rank }, relativeWrite: { throughput: rank, latency: rank }, idleWatts: null, activeWatts: null, ...extra });
  context.PS = [st(0, 8.8, false, 0, 0, 0), st(1, 7.1, false, 0, 0, 1), st(2, 5.2, false, 0, 0, 2), st(3, 0.062, true, 2500, 7500, 3), st(4, 0.044, true, 10500, 65000, 4)];
  const v = vm.runInContext("powerStateTable(PS, { 'Power Management': { powerState: 0 }, 'Autonomous Power State Transition': { enabled: true } })", context);
  assert.deepEqual([...v.head], ['State', 'Type', 'Max power', 'Wake-up time', 'Entry time', 'Speed']);
  assert.deepEqual([...v.rows[0]], ['PS0 (now)', 'Active', '8.8 W', 'instant', 'instant', 'fastest']);
  assert.deepEqual([...v.rows[3]], ['PS3', 'Sleep', '62 mW', '7.5 ms', '2.5 ms', 'level 4 of 5']);
  assert.deepEqual([...v.rows[4]], ['PS4', 'Sleep', '44 mW', '65 ms', '10.5 ms', 'level 5 of 5']);
  assert.equal(v.summary, '5 power states: 3 active (8.8 W, 7.1 W, 5.2 W) and 2 sleep (62 mW, 44 mW). Now in PS0. Automatic sleep (APST) is on.');
  assert.doesNotMatch([v.summary, ...v.head, ...v.rows.flat()].join(' | '), /throughput|nonOperational|[{}]|undefined|null/, 'no raw field names, JSON or empty values');
  const idle = vm.runInContext("powerStateTable([{ ...PS[0], idleWatts: 1.5, activeWatts: 6 }], null)", context);
  assert.deepEqual([...idle.head], ['State', 'Type', 'Max power', 'Wake-up time', 'Entry time', 'Speed', 'Idle power', 'Active power']);
  assert.equal(idle.summary, '1 power state: 1 active (8.8 W).');
  assert.equal(idle.rows[0][0], 'PS0');
});

test('big counts get thousands separators; IDs, codes and raw values do not', async () => {
  const element = () => ({ textContent: '', className: '', disabled: false, children: [], setAttribute() {}, append(...n) { this.children.push(...n); }, replaceChildren() { this.children = []; }, addEventListener() {} });
  const context = vm.createContext({ document: { querySelector: () => element(), createElement: element }, fetch: async () => ({ ok: true, json: async () => ({ devices: [] }) }) });
  vm.runInContext(await readFile(new URL('../../ui/app.js', import.meta.url), 'utf8'), context);
  const rows = Object.fromEntries(vm.runInContext(`flatten({ totalCapacityBytes: '2000398934016', unallocatedCapacityBytes: '0', dataUnitsRead: 123456789, powerOnHours: 1234, controllerId: 65535, ieeeOui: 6559860, firmwareRevision: '20230101', serial: 'SSDTEST0000000000001', dw0: 123456, smart: { hostReads: 98765 } })`, context));
  assert.equal(rows.totalCapacityBytes, '2,000,398,934,016');
  assert.equal(rows.unallocatedCapacityBytes, '0');
  assert.equal(rows.dataUnitsRead, '123,456,789');
  assert.equal(rows.powerOnHours, '1234', 'four digits stay as they are');
  assert.equal(rows['smart.hostReads'], '98,765');
  for (const k of ['controllerId', 'ieeeOui', 'firmwareRevision', 'serial', 'dw0']) assert.doesNotMatch(rows[k], /,/, k);
});

test('the ordinary-session banner says erase is off and names the self-test, not "read-only"', async () => {
  const html = await readFile(new URL('../../ui/index.html', import.meta.url), 'utf8');
  assert.match(html, /<span class="badge">ERASE OFF<\/span>/);
  assert.match(html, /Erase is off in this session/); assert.match(html, /self-test/);
  assert.doesNotMatch(html, /READ-ONLY PREVIEW|development build|early development|do not use it/i);
});
