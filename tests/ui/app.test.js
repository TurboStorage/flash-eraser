import { listenSafe } from '../../src/server/listen-safe.js';
import { source } from '../kits/source.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import { normalizeWindows, normalizeLinux, assessment, inventoryWarnings, windowsPowershellPath } from '../../src/drives/devices.js';
import { createServer } from '../../src/server/server.js';
import http from 'node:http';
import { readFileSync } from 'node:fs';
import { loadPanel, textOf } from '../kits/ui-fixture.js';
test('Windows discovery handles one disk and unknown fields',()=>{const [d]=normalizeWindows({Number:2,Size:1000,FriendlyName:' Drive ',IsSystem:true}); assert.equal(d.path,'\\\\.\\PhysicalDrive2'); assert.equal(d.model,'Drive'); assert.equal(d.serial,null); assert.equal(d.system,true); assert.match(assessment(d).capacity,/cannot verify/);});
test('Linux discovery excludes partitions and preserves unknown media',()=>{const d=normalizeLinux({blockdevices:[{type:'disk',path:'/dev/sda',size:512,rota:null},{type:'part',path:'/dev/sda1'}]}); assert.equal(d.length,1); assert.equal(d[0].media,null); assert.equal(d[0].system,null);});
test('missing safety flags remain unknown',()=>{const [w]=normalizeWindows({Number:1}); const [l]=normalizeLinux({blockdevices:[{type:'disk'}]}); assert.equal(w.system,null); assert.equal(w.boot,null); assert.equal(w.readOnly,null); assert.equal(l.readOnly,null);});
test('Linux inventory preserves descendant mounts and flags observed root',()=>{const [d]=normalizeLinux({blockdevices:[{type:'disk',path:'/dev/a',children:[{type:'part',path:'/dev/a1',fstype:'ext4',mountpoints:['/',null],children:[{type:'crypt',path:'/dev/mapper/x',mountpoints:['/data']}]}]}]}); assert.deepEqual(d.volumes,[{path:'/dev/a1',type:'part',filesystem:'ext4',mountpoints:['/']},{path:'/dev/mapper/x',type:'crypt',filesystem:null,mountpoints:['/data']}]); assert.equal(d.system,true); assert.equal(d.boot,null);});
test('Linux observed boot mount warns while absent boot and root remain unknown',()=>{const [a,b]=normalizeLinux({blockdevices:[{type:'disk',children:[{type:'part',mountpoints:['/boot/efi']}]},{type:'disk',children:[]}]}); assert.equal(a.boot,true); assert.equal(a.system,null); assert.equal(b.boot,null); assert.equal(b.system,null);});
test('Linux observed swap is positive-only',()=>{const [a,b]=normalizeLinux({blockdevices:[{type:'disk',children:[{type:'part',mountpoints:['[SWAP]']}]},{type:'disk'}]});assert.equal(a.swap,true);assert.equal(b.swap,null);});
test('Linux inventory includes filesystems directly on a disk',()=>{const [d]=normalizeLinux({blockdevices:[{type:'disk',path:'/dev/a',fstype:'ext4',mountpoints:['/data']}]}); assert.deepEqual(d.volumes,[{path:'/dev/a',type:'disk',filesystem:'ext4',mountpoints:['/data']}]);});
test('Linux descendant kernel device numbers remain attached to their nodes',()=>{const [d]=normalizeLinux({blockdevices:[{type:'disk',children:[{type:'part',path:'/dev/a1','maj:min':'8:1'}]}]}); assert.equal(d.volumes[0].kernelDeviceNumber,'8:1');});
test('malformed Linux device numbers remain unknown',()=>{const [d]=normalizeLinux({blockdevices:[{type:'disk','maj:min':'../../bad',children:[{type:'part','maj:min':'invalid'}]}]}); assert.equal(d.kernelDeviceNumber,null); assert.equal(d.volumes[0].kernelDeviceNumber,undefined);});
test('invalid Windows disk numbers are not turned into device paths',()=>{for(const number of [undefined, -1, '1', 1.5]) {const [d]=normalizeWindows({Number:number}); assert.equal(d.id,null); assert.equal(d.path,null);}});
test('Windows system PowerShell path cannot be a relative command',()=>{assert.match(windowsPowershellPath('C:\\Windows'),/^C:\\Windows\\System32\\/); assert.throws(()=>windowsPowershellPath('relative'),/unavailable/);});
test('Windows partition inventory distinguishes unavailable from empty and includes volume paths',()=>{const [a,b,c]=normalizeWindows([{Number:1,Partitions:null},{Number:2,Partitions:[]},{Number:3,Partitions:[{Path:'C:',Type:'Basic',FileSystem:'NTFS',AccessPaths:['C:',null]}]}]); assert.equal(a.volumes,null); assert.deepEqual(b.volumes,[]); assert.deepEqual(c.volumes,[{path:'C:',partition:null,type:'Basic',filesystem:'NTFS',mountpoints:['C:']}]); const [d]=normalizeWindows([{Number:4,Partitions:[{Number:1,Path:{},Type:'Reserved',AccessPaths:null}]}]); assert.equal(d.volumes[0].path,null); assert.equal(d.volumes[0].partition,1);});
test('Windows page file: yes blocks; no means none found on this disk (never proof); unread stays unknown',()=>{const [a,b,c]=normalizeWindows([{Number:1,PageFileObserved:true},{Number:2,PageFileObserved:false},{Number:3}]);assert.equal(a.pageFile,true);assert.match(a.pagingSource,/page-file/);assert.equal(b.pageFile,false);assert.match(b.pagingSource,/page-file/);assert.equal(c.pageFile,null);assert.equal(c.pagingSource,null);});
test('reported identity descriptors stay separate from transient OS locator',()=>{const [w]=normalizeWindows({Number:1,UniqueId:' id ',FirmwareVersion:'v1'}); const [l]=normalizeLinux({blockdevices:[{type:'disk',path:'/dev/a',wwn:'wwn',rev:'v2','maj:min':'8:0'}]}); assert.deepEqual([w.reportedUniqueId,w.firmware],['id','v1']); assert.deepEqual([l.reportedUniqueId,l.firmware,l.kernelDeviceNumber],['wwn','v2','8:0']);});
test('invalid or imprecise capacities are unknown rather than rounded',()=>{for(const value of [-1,1.5,'9007199254740993',true]) {assert.equal(normalizeWindows({Number:1,Size:value})[0].size,0); assert.equal(normalizeLinux({blockdevices:[{type:'disk',size:value}]})[0].size,0);} assert.equal(normalizeLinux({blockdevices:[{type:'disk',size:'4096',children:'invalid'}]})[0].size,4096);});
test('inventory warns of missing and repeated reported identifiers',()=>{const warnings=inventoryWarnings([{serial:'same',reportedUniqueId:'a'},{serial:'SAME',reportedUniqueId:null}]); assert.match(warnings[0].join(' '),/same serial/); assert.match(warnings[1].join(' '),/not reported/); assert.deepEqual(inventoryWarnings([{serial:'a',reportedUniqueId:'b'}]),[[]]);});
test('HTTP server refuses mutations and unknown resources',async()=>{const server=createServer(); await listenSafe(server); try {const base=`http://127.0.0.1:${server.address().port}`; assert.equal((await fetch(base+'/')).status,200); assert.equal((await fetch(base+'/api/devices',{method:'POST'})).status,405); assert.equal((await fetch(base+'/server.js')).status,404);} finally {await new Promise(resolve=>server.close(resolve));}});
test('HTTP server rejects a foreign Host header',async()=>{const server=createServer(); await listenSafe(server); try {const status=await new Promise((resolve,reject)=>{http.get({host:'127.0.0.1',port:server.address().port,path:'/',headers:{Host:'attacker.example'}},res=>{res.resume();resolve(res.statusCode);}).on('error',reject);}); assert.equal(status,403);} finally {await new Promise(resolve=>server.close(resolve));}});
test('malformed request targets do not crash the preview server',async()=>{const server=createServer();await listenSafe(server);try{const port=server.address().port;const status=await new Promise((resolve,reject)=>{http.get({host:'127.0.0.1',port,path:'http://['},res=>{res.resume();resolve(res.statusCode)}).on('error',reject)});assert.equal(status,400);assert.equal((await fetch(`http://127.0.0.1:${port}/`)).status,200);}finally{await new Promise(resolve=>server.close(resolve));}});
test('health route requires an intentional request and exact current inventory entry',async()=>{let current=[{id:'fixture',path:'/fixture',reportedUniqueId:'fixture-id'}]; const server=createServer({discoverDevices:async()=>structuredClone(current),linuxHealth:async()=>({status:'reported'}),windowsHealth:async()=>({status:'reported'})}); await listenSafe(server); try {const base=`http://127.0.0.1:${server.address().port}`; const options={headers:{'X-Flash-Eraser-Request':'health'}}; const {snapshotId}=await (await fetch(base+'/api/devices',{headers:{'X-Flash-Eraser-Request':'devices'}})).json(); const suffix=`&snapshot=${snapshotId}`; assert.equal((await fetch(base+'/api/health?device=fixture')).status,403); assert.equal((await fetch(base+'/api/health?device=fixture',{headers:{...options.headers,'Sec-Fetch-Site':'cross-site'}})).status,403); assert.equal((await fetch(base+'/api/health?device=missing'+suffix,options)).status,404); const response=await fetch(base+'/api/health?device=fixture'+suffix,options); assert.equal((await response.json()).health.status,'reported'); current=[{id:'fixture',path:'/fixture',reportedUniqueId:'replacement'}]; assert.equal((await fetch(base+'/api/health?device=fixture'+suffix,options)).status,409);} finally {await new Promise(resolve=>server.close(resolve));}});
test('health route rejects concurrent queries until the first ends',async()=>{let release,started; const entered=new Promise(r=>{started=r;}); const pending=()=>new Promise(r=>{release=r;started();}); const server=createServer({discoverDevices:async()=>[{id:'fixture',path:'/fixture',reportedUniqueId:'fixture-id'}],linuxHealth:pending,windowsHealth:pending}); await listenSafe(server); try {const base=`http://127.0.0.1:${server.address().port}`, options={headers:{'X-Flash-Eraser-Request':'health'}}; const {snapshotId}=await (await fetch(base+'/api/devices',{headers:{'X-Flash-Eraser-Request':'devices'}})).json(); const url=base+`/api/health?device=fixture&snapshot=${snapshotId}`; const first=fetch(url,options); await entered; assert.equal((await fetch(url,options)).status,429); release({status:'unavailable'}); assert.equal((await first).status,200);} finally {if(release) release({status:'unavailable'}); await new Promise(resolve=>server.close(resolve));}});
test('inventory API attaches source and time to reported identity fields',async()=>{const server=createServer({now:()=>1000,discoverDevices:async()=>[{id:'fixture',path:'/fixture',serial:null,source:'fixture'}]});await listenSafe(server);try{const response=await fetch(`http://127.0.0.1:${server.address().port}/api/devices`, { headers: { 'X-Flash-Eraser-Request': 'devices' } });const data=await response.json();assert.equal(data.devices[0].identityObservation.values.serial.state,'unknown');assert.equal(data.devices[0].identityObservation.values.path.observedAt,data.observedAt);assert.equal(data.devices[0].identityObservation.values.path.source,'fixture');}finally{await new Promise(resolve=>server.close(resolve));}});
test('health result is discarded if reported identity changes during query',async()=>{let current=[{id:'fixture',path:'/fixture',reportedUniqueId:'one'}]; const query=async()=>{current=[{id:'fixture',path:'/fixture',reportedUniqueId:'two'}]; return {status:'reported'};}; const server=createServer({discoverDevices:async()=>structuredClone(current),linuxHealth:query,windowsHealth:query}); await listenSafe(server); try {const base=`http://127.0.0.1:${server.address().port}`; const {snapshotId}=await (await fetch(base+'/api/devices',{headers:{'X-Flash-Eraser-Request':'devices'}})).json(); const response=await fetch(base+`/api/health?device=fixture&snapshot=${snapshotId}`,{headers:{'X-Flash-Eraser-Request':'health'}}); assert.equal(response.status,409); assert.match((await response.json()).error,/discarded/);} finally {await new Promise(resolve=>server.close(resolve));}});
test('health query rejects expired and rolled-back snapshots',async()=>{let clock=100000; const server=createServer({now:()=>clock,discoverDevices:async()=>[{id:'fixture',path:'/fixture',reportedUniqueId:'id'}]}); await listenSafe(server); try {const base=`http://127.0.0.1:${server.address().port}`; const {snapshotId}=await (await fetch(base+'/api/devices',{headers:{'X-Flash-Eraser-Request':'devices'}})).json(); const url=base+`/api/health?device=fixture&snapshot=${snapshotId}`, options={headers:{'X-Flash-Eraser-Request':'health'}}; clock=100000+30*60*1000+1; assert.equal((await fetch(url,options)).status,409); clock=99999; assert.equal((await fetch(url,options)).status,409);} finally {await new Promise(resolve=>server.close(resolve));}});
test('capability endpoint requires a fresh snapshot and explicit request header',async()=>{const fixture={id:'fixture',path:'/dev/fixture',reportedUniqueId:'id'};const server=createServer({platform:'linux',discoverDevices:async()=>[fixture],linuxCapabilities:async path=>{assert.equal(path,'/dev/fixture');return {status:'reported',rawSanitizeCapabilities:'0x00000001'};}});await listenSafe(server);try{const base=`http://127.0.0.1:${server.address().port}`;const {snapshotId}=await(await fetch(base+'/api/devices',{headers:{'X-Flash-Eraser-Request':'devices'}})).json();const url=base+`/api/capabilities?device=fixture&snapshot=${snapshotId}`;assert.equal((await fetch(url)).status,403);const response=await fetch(url,{headers:{'X-Flash-Eraser-Request':'capabilities'}});assert.equal(response.status,200);const {capabilities}=await response.json();assert.equal(capabilities.status,'reported');}finally{await new Promise(resolve=>server.close(resolve));}});
test('elevate endpoint requires intentional header and rejects non-Windows',async()=>{const server=createServer({platform:'linux'});await listenSafe(server);try{const base=`http://127.0.0.1:${server.address().port}`;assert.equal((await fetch(base+'/api/elevate',{method:'POST'})).status,403);assert.equal((await fetch(base+'/api/elevate',{method:'POST',headers:{'X-Flash-Eraser-Request':'elevate','Sec-Fetch-Site':'cross-site'}})).status,403);const res=await fetch(base+'/api/elevate',{method:'POST',headers:{'X-Flash-Eraser-Request':'elevate'}});assert.equal(res.status,400);}finally{await new Promise(resolve=>server.close(resolve));}});

// ---- Device list (app.js in the ui-fixture DOM): request header, short serials, order, system disk ----
const inventory = () => [
  { id: 'd3', model: 'Fixture SSD 8TB', serial: 'AAAA00001234', path: '\\\\.\\PhysicalDrive3', bus: 'NVMe', size: 8e12, system: false, boot: false },
  { id: 'd0', model: 'Fixture Boot 2TB', serial: 'SYS0FIX0000', path: '\\\\.\\PhysicalDrive0', bus: 'NVMe', size: 2e12, system: true, boot: true },
  { id: 'd1', model: 'Fixture SSD 8TB', serial: 'BBBB00001234', path: '\\\\.\\PhysicalDrive1', bus: 'NVMe', size: 8e12, system: false, boot: false },
  { id: 'd2', model: 'Fixture Stick', serial: null, path: '\\\\.\\PhysicalDrive2', bus: 'USB', size: 32e9 },
];
// Like server.js: /api/devices without X-Flash-Eraser-Request: devices is refused with 403.
const devicesRoute = (devices) => (url, o) => url === '/api/devices' ? (o?.headers?.['X-Flash-Eraser-Request'] === 'devices' ? { body: { snapshotId: 'snap', observedAt: 't', devices } } : { status: 403, body: {} }) : { body: {} };
const listed = (p) => p.q('#devices').children.map((b) => textOf(b));
test('device list request carries X-Flash-Eraser-Request: devices (the server refuses it otherwise)', async () => {
  const p = await loadPanel('app.js', { fetch: devicesRoute(inventory()) });
  const call = p.calls.find((c) => c.url === '/api/devices');
  assert.equal(call.opts.headers?.['X-Flash-Eraser-Request'], 'devices');
  assert.equal(p.q('#count').textContent, 4); assert.equal(p.q('#devices').children.length, 4);
});
test('device list is sorted by disk number; drives without one keep the server order after them', async () => {
  const p = await loadPanel('app.js', { fetch: devicesRoute([{ id: 'x', model: 'No number A' }, ...inventory(), { id: 'y', model: 'No number B', path: '/dev/sdb' }]) });
  assert.deepEqual(listed(p).map((t) => t.match(/Disk \d+|No number \w/)[0]), ['Disk 0', 'Disk 1', 'Disk 2', 'Disk 3', 'No number A', 'No number B']);
  const linux = await loadPanel('app.js', { fetch: devicesRoute([{ id: 'b', model: 'B', path: '/dev/nvme1n1' }, { id: 'a', model: 'A', path: '/dev/nvme0n1' }]) });
  assert.deepEqual(listed(linux).map((t) => t.match(/\/dev\/nvme\dn1/)[0]), ['/dev/nvme1n1', '/dev/nvme0n1'], 'no disk number: server order kept, path shown');
});
test('device list shows a serial suffix long enough to tell drives apart, and the disk number', async () => {
  const p = await loadPanel('app.js', { fetch: devicesRoute(inventory()) });
  const [d0, d1, d2, d3] = listed(p);
  assert.match(d1, /Fixture SSD 8TB .*Disk 1 · NVMe · S\/N …B00001234/, 'two drives end in 00001234: the suffix grows until it differs');
  assert.match(d3, /Disk 3 · NVMe · S\/N …A00001234/);
  assert.match(d0, /Disk 0 · NVMe · S\/N …0000/, 'four characters when they are already unique');
  assert.match(d2, /Disk 2 · USB · no serial reported/);
  const short = await loadPanel('app.js', { fetch: devicesRoute([{ id: 's', model: 'M', serial: 'AB1', path: '\\\\.\\PhysicalDrive5' }]) });
  assert.match(listed(short)[0], /S\/N AB1(?!\d)/, 'a serial of 4 characters or fewer is shown whole');
  const rlo = String.fromCharCode(0x202e), hostile = await loadPanel('app.js', { fetch: devicesRoute([{ id: 'h', model: 'M', serial: `ABCDEF${rlo}GH`, path: '\\\\.\\PhysicalDrive6' }]) });
  assert.ok(!listed(hostile)[0].includes(rlo) && listed(hostile)[0].includes(`S/N …F${String.fromCharCode(0xfffd)}GH`), 'a bidi character inside the shown suffix is made visible');
});
const findBadge = (n) => (String(n.className).split(' ').includes('devbadge') ? n.textContent : (n.children ?? []).map(findBadge).find(Boolean) ?? null);
test('device list marks the system or boot disk with a "System disk" badge, and only that one', async () => {
  const p = await loadPanel('app.js', { fetch: devicesRoute([...inventory(), { id: 'd9', model: 'Boot only', serial: 'BOOT9', path: '\\\\.\\PhysicalDrive9', system: false, boot: true }]) });
  assert.deepEqual(p.q('#devices').children.map(findBadge), ['System disk', null, null, null, 'System disk']);
});
const allBadges = (n) => [...(String(n.className).split(' ').includes('devbadge') ? [n] : []), ...(n.children ?? []).filter((c) => c && typeof c === 'object').flatMap(allBadges)];
test('device list shows an "In use" badge (after System disk) for a disk the server reports leased, and says by what', async () => {
  const inv = inventory().map((d) => ({ ...d, leased: { d0: 'erase', d1: 'scan', d2: 'some-new-kind' }[d.id] ?? null }));
  const p = await loadPanel('app.js', { fetch: devicesRoute([...inv, { id: 'd7', model: 'Old server', serial: 'OLD7', path: '\\\\.\\PhysicalDrive7' }]) });
  const rows = p.q('#devices').children.map(allBadges);
  assert.deepEqual(rows.map((r) => r.map((b) => b.textContent)), [['System disk', 'In use'], ['In use'], ['In use'], [], []], 'disk 0, 1, 2, 3, 7 (no leased field: no badge)');
  assert.deepEqual(rows[0].map((b) => b.className), ['devbadge system', 'devbadge inuse']);
  assert.equal(rows[0][1].title, 'In use: an erase job is running on this disk');
  assert.equal(rows[1][0].title, 'In use: a media scan is running on this disk');
  assert.equal(rows[2][0].title, 'In use: another operation is running on this disk', 'an unknown kind is not shown raw');
});
test('style.css colours the In use badge and every job state the history shows (none left default-coloured)', () => {
  const css = readFileSync(new URL('../../ui/style.css', import.meta.url), 'utf8');
  assert.match(css, /\.devbadge\.inuse\{[^}]*color:/);
  for (const s of ['passed', 'failed', 'unknown', 'not-started', 'interrupted', 'running']) assert.match(css, new RegExp(`\\.hist\\.${s}[,{]`), s);
});

// ---- Index.html: landmarks, live regions, labels, CSP-safe markup ----
const html = readFileSync(new URL('../../ui/index.html', import.meta.url), 'utf8');
test('index.html: banner, main and footer are separate landmarks; a skip link reaches the device list', () => {
  const at = (s) => html.indexOf(s);
  assert.ok(at('<header') > -1 && at('</header>') < at('<main'), 'the header is outside <main> (a banner landmark)');
  assert.ok(at('<footer') > at('</main>'), 'the footer is outside <main> (a contentinfo landmark)');
  assert.match(html, /<a class="skip" href="#devices-heading">/);
  assert.match(html, /<span class="badge">ERASE OFF<\/span>/);
});
test('index.html: every status line is a polite live region; progress bars are labelled', () => {
  const statuses = html.match(/<[^>]+role="status"[^>]*>/g);
  assert.ok(statuses.length >= 10);
  for (const s of statuses) assert.match(s, /aria-live="polite"/, s);
  for (const p of html.match(/<progress[^>]*>/g)) assert.match(p, /aria-label="[^"]+"/, p);
});
test('index.html: the sector map canvas points to its text table; there is no code to type', () => {
  const by = html.match(/<canvas id="scan-map"[^>]*aria-describedby="([^"]+)"/);
  assert.ok(by, 'canvas has aria-describedby'); for (const id of by[1].split(' ')) assert.ok(html.includes(`id="${id}"`), id);
  assert.match(html, /<table id="scan-map-table"/);
  assert.doesNotMatch(html, /session-code|erase code/i);
});
test('UI stays CSP-compatible: no inline scripts, handlers or style attributes; no HTML sinks in the browser scripts', () => {
  for (const s of html.match(/<script[^>]*>/g)) assert.match(s, /src="\/[\w-]+\.js"/);
  assert.doesNotMatch(html, /\son[a-z]+\s*=/i); assert.doesNotMatch(html, /\sstyle\s*=/i);
  for (const f of ['app.js', 'scan-ui.js', 'tools-ui.js', 'monitor-ui.js']) assert.doesNotMatch(source(f), /innerHTML|outerHTML|insertAdjacentHTML|document\.write/, f);
});

// The erase plan table (app.js renderCapabilitiesVisual): an unavailable row shows its blockers, then its notes
// (erase time) in the small note style, and its class in the Level column.
test('app erase plan table: an unavailable row shows its erase-time note under its blocker and its class', async () => {
  const p = await loadPanel('app.js', { fetch: devicesRoute(inventory()) });
  const wrap = p.document.createElement('div');
  p.ctx.renderCapabilitiesVisual({ erasePlan: { recommended: null, methods: [{ label: 'ATA Security Erase (normal)', assurance: 'clear', available: false, blockers: ['Security is frozen.'], warnings: ['Erase time (IDENTIFY word 89): more than 508 minutes.', 'Never run on hardware yet.'], hardwareNotice: 'Never run on hardware yet.' }] } }, wrap);
  const text = textOf(wrap);
  assert.match(text, /Security is frozen\..*Erase time \(IDENTIFY word 89\): more than 508 minutes\./s);
  assert.doesNotMatch(text, /Never run on hardware yet\./, 'the hardware notice is shown by the route list, not repeated here');
  assert.match(text, /CLEAR/);
});
test('a system clock set back a little does not expire the drive list; its real age and a large step either way do', async (t) => {
  let clock = 1_800_000_000_000, running = 5000;
  t.mock.method(Date, 'now', () => clock); t.mock.method(performance, 'now', () => running);
  const server = createServer({ discoverDevices: async () => [{ id: 'fixture', path: '/fixture', reportedUniqueId: 'id' }], linuxHealth: async () => ({}), windowsHealth: async () => ({}) });
  await listenSafe(server);
  try {
    const base = `http://127.0.0.1:${server.address().port}`;
    const { snapshotId } = await (await fetch(base + '/api/devices', { headers: { 'X-Flash-Eraser-Request': 'devices' } })).json();
    const ask = async () => (await fetch(base + `/api/health?device=fixture&snapshot=${snapshotId}`, { headers: { 'X-Flash-Eraser-Request': 'health' } })).status;
    clock -= 60; running += 1000; assert.equal(await ask(), 200);
    clock -= 60_000; assert.equal(await ask(), 409, 'more than a small step back'); clock += 60_000;
    clock += 30 * 60 * 1000 + 61; assert.equal(await ask(), 409, 'the clock moved on while the other stood still');
    clock -= 30 * 60 * 1000; running += 30 * 60 * 1000; assert.equal(await ask(), 409, 'the list is too old');
  } finally { await new Promise((resolve) => server.close(resolve)); }
});
