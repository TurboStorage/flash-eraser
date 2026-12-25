// Tools panel for the selected drive: administrator read (UAC), TRIM and encryption state, Sanitize
// status, shortcuts to PSID revert and the live monitor. Uses app.js globals (selected,
// selectedCapabilities, snapshotId, display) and the fe:select / fe:plan events.
(() => {
  const q = (s) => document.querySelector(s);
  let elevated = null;
  const session = () => window.flashEraserSession.headers();
  const steps = window.flashEraserConfirm.create('dt', () => driveButtons());
  const line = (label, value, cls = '') => { const r = document.createElement('div'); r.className = `tool-line ${cls}`; const a = document.createElement('span'); a.textContent = label; const b = document.createElement('strong'); b.textContent = value; r.append(a, b); return r; };

  function render() {
    q('#tools-section').hidden = !selected;
    q('#tools-title').textContent = selected ? display(selected.shownModel || selected.model || selected.path || '') : '';
    const c = selectedCapabilities, box = q('#tools-state'); box.replaceChildren();
    if (!c) { const p = document.createElement('p'); p.className = 'erase-hint'; p.textContent = 'Load "Drive info & erase plan" first; the tools use what it reads.'; box.append(p); buttons(); return; }
    const t = c.trim;
    if (t) {
      const icon = { 'active-working': '✔', 'active-unproven': '✔', 'active-failing': '⚠', off: '✖', unknown: '?' }[t.state] ?? '?';
      box.append(line('TRIM', `${icon} ${t.summary}`, t.state));
      for (const f of t.facts ?? []) box.append(line('', f, 'fact'));
    }
    const e = elevated?.encryption ?? c.encryption;
    if (e) {
      box.append(line('Encryption', e.encrypted === true ? 'Encrypted (see below)' : e.encrypted === false ? 'Not encrypted' : 'Partly unknown (needs administrator rights)', e.encrypted === true ? 'enc-on' : ''));
      for (const i of e.items) box.append(line(i.layer, i.summary, 'fact'));
      for (const n of e.notes ?? []) box.append(line('Note', n, 'fact note'));
    }
    const san = c.logs?.sanitize;
    box.append(line('Sanitize status', san ? `${san.status}${san.progressPercent != null ? ` (${san.progressPercent}%)` : ''}` : (c.identifyController?.sanicap?.raw ? 'not read' : 'drive has no Sanitize'), 'fact'));
    const rel = elevated?.elevated?.reliability;
    if (rel) box.append(line('Windows reliability counters', `temperature ${rel.temperature ?? '?'} °C (max ${rel.temperatureMax ?? '?'}), power-on ${rel.powerOnHours ?? '?'} h, wear ${rel.wear ?? '?'}%, read errors ${rel.readErrorsTotal ?? 0}, write errors ${rel.writeErrorsTotal ?? 0}`, 'fact'));
    buttons();
  }
  function buttons() {
    const plan = selectedCapabilities?.erasePlan, psid = plan?.methods.find((m) => m.method === 'tcg-psid-revert');
    q('#tool-elevated').disabled = !selected?.id || !snapshotId;
    q('#tool-psid').disabled = !psid;
    q('#tool-psid').title = psid ? (psid.available ? 'Open the erase panel with PSID revert chosen' : `Not available: ${psid.blockers.join(' ') || psid.supportUnknown || 'unknown'}`) : 'Load the erase plan first';
    q('#tool-monitor').disabled = !selected?.id;
    if (typeof driveButtons === 'function') try { driveButtons(); } catch { /* not ready yet */ }
  }
  async function readElevated() {
    if (!selected?.id || !snapshotId) return;
    const target = selected; q('#tool-elevated').disabled = true; q('#tools-status').textContent = 'Waiting for the Windows administrator prompt (UAC). Approve it to read TCG, BitLocker and reliability counters; nothing is written.';
    try {
      const r = await fetch(`/api/elevated?device=${encodeURIComponent(target.id)}&snapshot=${encodeURIComponent(snapshotId)}`, { headers: { 'X-Flash-Eraser-Request': 'elevated', ...(await session()) } });
      const d = await r.json(); if (!r.ok) throw Error(d.error || `HTTP ${r.status}`); if (selected !== target) return;
      elevated = d;
      if (d.erasePlan && selectedCapabilities) { selectedCapabilities.erasePlan = d.erasePlan; if (d.elevated?.tcg) selectedCapabilities.tcg = d.elevated.tcg; document.dispatchEvent(new CustomEvent('fe:plan')); }
      q('#tools-status').textContent = d.elevated?.error ? `Administrator read finished with an error: ${display(d.elevated.error)}` : 'Administrator read done (read only).';
      render();
    } catch (err) { q('#tools-status').textContent = `Administrator read not done: ${display(err.message)}`; }
    finally { buttons(); }
  }
  // Drive control (drive-tools.js / win-prep.js through /api/drive/*).
  const DH = { 'X-Flash-Eraser-Request': 'drive' };
  let driveOpts = null;
  // Options come from the server: Windows or Linux file systems and partition tables.
  function fillOptions() {
    const fill = (sel, keys, labels = {}) => { const keep = sel.value; sel.replaceChildren(); for (const k of keys) { const o = document.createElement('option'); o.value = k; o.textContent = labels[k] ?? k; sel.append(o); } if (keys.includes(keep)) sel.value = keep; };
    fill(q('#dt-fs'), Object.keys(driveOpts.filesystems ?? {}), { vfat: 'FAT32 (vfat)', exfat: 'exFAT', ntfs: 'NTFS' });
    fill(q('#dt-style'), Object.keys(driveOpts.styles ?? {}), { none: 'None (whole device)' });
    const linux = driveOpts.platform === 'linux';
    q('#dt-offline').textContent = linux ? 'Unmount' : 'Take offline';
    q('#dt-offline').title = linux ? 'Unmounts every mounted partition of this drive (udisks, or umount as root). Refuses system mounts and swap.' : q('#dt-offline').title;
    q('#dt-eject').textContent = linux ? 'Power off (USB)' : 'Safely eject';
    // The administrator read asks through a Windows prompt. On Linux the plan itself reads what the session may read.
    q('#dt-check').hidden = q('#dt-online').hidden = q('#tool-elevated').hidden = linux;
    if (linux) q('#tools-help').textContent = 'TRIM, encryption and status for the selected drive, and shortcuts. Start the app with sudo to read everything.';
    q('#dt-compress').parentElement.hidden = linux;
    q('#dt-retrim').parentElement.lastChild.textContent = linux ? ' TRIM the drive while formatting (mkfs discard)' : ' TRIM free space afterwards';
    if (driveOpts.prepareImage) q('#dt-explain').dataset.dev = 'DEV mode: prepare formats an image file, not the drive.';
  }
  fetch('/api/drive/options', { headers: DH }).then((r) => r.json()).then((d) => { driveOpts = d; fillOptions(); driveButtons(); explain(); }).catch(() => {});
  function driveButtons() {
    const has = Boolean(selected?.id && snapshotId), act = has && driveOpts?.actionsEnabled, sys = selected?.system || selected?.boot;
    q('#dt-holders').disabled = !has;
    for (const id of ['#dt-check', '#dt-offline', '#dt-online']) q(id).disabled = !act;
    for (const id of ['#lk-read', '#lk-lock', '#lk-unlock']) q(id).disabled = !act;
    q('#dt-eject').disabled = !act || !/usb/i.test(String(selected?.bus ?? ''));
    // An NVMe drive is shown with the serial it answers with, known only after the drive data is read.
    const d = steps.show(), needRead = String(selected?.bus ?? '').toLowerCase() === 'nvme' && !selectedCapabilities?.identifyController, ready = Boolean(act && !sys && d?.serial && !needRead);
    q('#dt-lock').hidden = !ready; steps.enable(ready);
    q('#dt-pick').textContent = ready || !has ? '' : !act ? 'Preparing a drive needs an administrator session.' : needRead ? 'Read the drive data first (Drive info & erase plan).' : 'This drive reports no serial; refused.';
    q('#dt-destroys').textContent = ready ? `DESTROYS ALL DATA on ${d.name} (${d.model}, serial ${d.serial}). Flash Eraser checks the serial again and refuses the system disk and a drive in use before the first write.` : '';
    q('#dt-go').textContent = ready ? `Format ${d.name} as ${q('#dt-fs').value}: ${d.model}, serial ${d.serial}` : 'Format';
    q('#dt-go').disabled = !(ready && steps.done());
    q('#dt-prepare').hidden = !selected || sys;
  }
  function explain() {
    const f = driveOpts?.filesystems?.[q('#dt-fs').value], s = driveOpts?.styles?.[q('#dt-style').value];
    q('#dt-explain').textContent = [s && `${q('#dt-style').value}: ${s}`, f && `${q('#dt-fs').value}: ${f.note}`].filter(Boolean).join(' ');
    if (f) {
      q('#dt-label').maxLength = f.maxLabel;
      const sel = q('#dt-unit'), keep = sel.value; sel.replaceChildren();
      for (const u of f.units ?? f.blocks ?? [0]) { const o = document.createElement('option'); o.value = String(u); o.textContent = u ? (u >= 1048576 ? `${u / 1048576} MiB` : `${u / 1024} KiB`) : 'Default'; sel.append(o); }
      if ([...sel.options].some((o) => o.value === keep)) sel.value = keep;
      q('#dt-compress').disabled = !f.compression; if (!f.compression) q('#dt-compress').checked = false;
    }
    const h = driveOpts?.help; if (h) q('#dt-explain').title = [h.unit, h.full, h.retrim, h.compression].join('\n\n');
    if (h) q('#dt-explain').textContent += ` ${h.unit}`;
    if (q('#dt-explain').dataset.dev) q('#dt-explain').textContent = `${q('#dt-explain').dataset.dev} ${q('#dt-explain').textContent}`;
  }
  function showResult(title, r) {
    const box = q('#dt-result'); box.replaceChildren(); box.append(line(title, r.ok ? '✔ done' : `✖ ${r.error ?? 'failed'}`, r.ok ? 'active-working' : 'off'));
    for (const s of r.steps ?? []) box.append(line('', s, 'fact'));
    const linux = driveOpts?.platform === 'linux';
    if (r.volumes) for (const v of r.volumes) box.append(line('Volume', linux ? `${v.path} ${v.fs ?? '(no file system)'} ${v.label ?? ''} ${v.mounts?.length ? '· mounted on ' + v.mounts.join(', ') : '· not mounted'}`.trim() : `${v.letter ? v.letter + ':' : '(no letter)'} ${v.fs ?? ''} ${v.label ?? ''} ${v.type ? '· ' + v.type : ''}`.trim(), 'fact'));
    if (r.swap) box.append(line('Swap', 'swap is active on this drive (swapoff first)', 'off'));
    if (r.holders) { box.append(line('Using it', r.holders.length ? `${r.holders.length} program(s)` : linux ? 'no program has files open on its mounted partitions' : 'no program found running from it (antivirus, indexing or Explorer windows can still hold it; the lock test is the proof)', r.holders.length ? 'off' : '')); for (const h of r.holders) box.append(line(`${h.name} (${h.pid})`, h.reason, 'fact')); if (r.limited) box.append(line('Note', linux ? 'Without root only your own programs are visible; start with sudo to see all.' : 'Some programs could not be inspected without administrator rights.', 'fact note')); }
    if (r.refused) box.append(line('Refused', r.refused, 'off'));
    if (r.letter) box.append(line('Ready', `drive ${r.letter}: · ${((r.sizeBytes ?? 0) / 1e9).toFixed(1)} GB`, 'active-working'));
  }
  async function driveCall(action, extra = {}) {
    if (!selected?.id || !snapshotId) return;
    q('#tools-status').textContent = action === 'holders' ? 'Looking for programs using this drive…' : `Running: ${action}…`;
    try {
      const r = action === 'holders'
        ? await fetch(`/api/drive/holders?device=${encodeURIComponent(selected.id)}&snapshot=${encodeURIComponent(snapshotId)}`, { headers: DH })
        : await fetch('/api/drive/action', { method: 'POST', headers: { ...DH, 'Content-Type': 'application/json', ...(await session()) }, body: JSON.stringify({ snapshot: snapshotId, device: selected.id, action, ...extra }) });
      const d = await r.json(); if (!r.ok && !d.steps) throw Error(d.error || `HTTP ${r.status}`);
      showResult({ holders: 'What is using it', check: 'Lock test', offline: 'Take offline', online: 'Bring online', eject: 'Safely eject', prepare: 'Prepare for use' }[action], d);
      q('#tools-status').textContent = '';
    } catch (e) { q('#tools-status').textContent = `Not done: ${display(e.message)}`; }
  }
  q('#dt-holders').addEventListener('click', () => driveCall('holders'));
  q('#dt-check').addEventListener('click', () => driveCall('check'));
  q('#dt-offline').addEventListener('click', () => driveCall('offline'));
  q('#dt-online').addEventListener('click', () => driveCall('online'));
  q('#dt-eject').addEventListener('click', () => driveCall('eject'));
  // Opal lock panel (tcg-lock-route.js). Plain on purpose: it destroys nothing, the session key is the gate (server.js), and the
  // route refuses the OS disk and, for lock, a disk in use. The password is copied into the request and
  // the field is cleared at once and again after the request, whatever its outcome. Nothing is stored.
  const yn = (v) => (v === true ? 'yes' : v === false ? 'no' : 'unknown');
  function showLock(d) {
    const box = q('#lk-result'); box.replaceChildren();
    for (const x of d.ranges ?? []) box.append(line(`Range ${x.range}`, `read locked ${yn(x.readLocked)}, write locked ${yn(x.writeLocked)}, read lock enabled ${yn(x.readLockEnabled)}, write lock enabled ${yn(x.writeLockEnabled)}`, 'fact'));
    if (d.mbr) box.append(line('Shadow MBR', `enabled ${yn(d.mbr.enable)}, done ${yn(d.mbr.done)}`, 'fact'));
    if (d.discovery) box.append(line('Locking (Level 0)', `locked ${yn(d.discovery.locked)}, locking enabled ${yn(d.discovery.lockingEnabled)}, MBR enabled ${yn(d.discovery.mbrEnabled)}, MBR done ${yn(d.discovery.mbrDone)}`, 'fact'));
  }
  async function lockCall(action) {
    if (!selected?.id || !snapshotId) return;
    const pw = q('#lk-password');
    const body = { action, authority: q('#lk-authority').value, ranges: [Number(q('#lk-range').value)], hash: q('#lk-hash').value, password: pw.value };
    pw.value = '';
    q('#lk-status').textContent = action === 'status' ? 'Reading…' : `Running: ${action}…`;
    try {
      const r = await fetch('/api/drive/tcg-lock', { method: 'POST', headers: { ...DH, 'Content-Type': 'application/json', ...(await session()) }, body: JSON.stringify({ snapshot: snapshotId, device: selected.id, ...body }) });
      const d = await r.json();
      if (!r.ok) throw Error(d.error || `HTTP ${r.status}`);
      if (d.ok === false) throw Error(d.error || 'failed');
      showLock(d);
      const notEnforced = d.notEnforced ?? [];
      q('#lk-status').textContent = action === 'status' ? (d.ranges ? 'Status read (read only).' : 'Level 0 status read; enter the password for range state.')
        : notEnforced.length ? `Locked, but the drive does not enforce range ${notEnforced.join(', ')} (ReadLockEnabled or WriteLockEnabled is not on). Not changed here.`
        : `${action === 'lock' ? 'Locked' : 'Unlocked'}.`;
      if (d.experimental) q('#lk-status').textContent += ` ${d.experimental}.`;
    } catch (e) { q('#lk-status').textContent = `Not done: ${display(e.message)}`; }
    finally { pw.value = ''; body.password = ''; }
  }
  q('#lk-read').addEventListener('click', () => lockCall('status'));
  q('#lk-lock').addEventListener('click', () => lockCall('lock'));
  q('#lk-unlock').addEventListener('click', () => lockCall('unlock'));
  q('#dt-go').addEventListener('click', () => {
    if (q('#dt-go').disabled) return;
    const confirm = steps.word(), { expected } = window.flashEraserConfirm.drive();
    steps.clear(); driveButtons();
    return driveCall('prepare', { confirm, expected, opts: { style: q('#dt-style').value, fs: q('#dt-fs').value, label: q('#dt-label').value, unit: Number(q('#dt-unit').value) || 0, compression: q('#dt-compress').checked, full: q('#dt-full').checked, retrim: q('#dt-retrim').checked } });
  });
  // Another option is another action: the steps start again.
  for (const id of ['#dt-fs', '#dt-style', '#dt-label', '#dt-unit', '#dt-compress', '#dt-full', '#dt-retrim']) q(id).addEventListener('change', () => { steps.clear(); driveButtons(); });
  for (const id of ['#dt-fs', '#dt-style']) q(id).addEventListener('change', explain);
  document.addEventListener('fe:select', () => { q('#dt-result').replaceChildren(); steps.clear(); setTimeout(driveButtons, 0); });
  // Drive self-test (NVMe 14h, /api/selftest): status from log 06h, read without administrator;
  // start and abort go through one administrator prompt (Windows) or need sudo (Linux).
  const SH = { 'X-Flash-Eraser-Request': 'selftest' };
  const st = { for: null, data: null, error: null, busy: false, inFlight: false, timer: null, pollFor: null };
  // Thousands separators for 5 or more digits, on the digit string (an LBA can pass 2^53).
  const group = (v) => { const s = String(v ?? ''); return /^\d{5,}$/.test(s) ? s.replace(/\B(?=(\d{3})+(?!\d))/g, ',') : s; };
  const KIND_NAME = { short: 'Short', extended: 'Extended', vendor: 'Vendor' };
  const cap = (s) => { const t = String(s ?? ''); return t.charAt(0).toUpperCase() + t.slice(1); };
  const isNvme = () => String(selected?.bus ?? '').toLowerCase() === 'nvme';
  const running = () => Boolean(st.data?.log && st.data.log.current && st.data.log.current !== 'none');
  function stopPoll() { if (st.timer) clearInterval(st.timer); st.timer = null; st.pollFor = null; }
  function startPoll() { st.pollFor = selected?.id ?? null; if (!st.timer) st.timer = setInterval(pollTick, 5000); }
  // Ticks use the light poll (Identify + log 06h; it outlives the 30-minute inventory snapshot);
  // the full read (readiness, extended-test estimate) runs on load and once the test has ended.
  function pollTick() { if (!st.pollFor || selected?.id !== st.pollFor) { stopPoll(); return; } if (!st.inFlight) loadSelfTest({ poll: Boolean(st.data) }); }
  function renderSelfTest() {
    q('#st-block').hidden = !selected || !isNvme();
    const d = st.data, log = d?.log ?? null;
    q('#st-help').textContent = d?.platform === 'linux'
      ? 'The drive checks its own media and electronics in the background. A self-test does not change your data. Starting or aborting one needs Flash Eraser running with sudo.'
      : 'The drive checks its own media and electronics in the background. A self-test does not change your data. Starting or aborting one needs one administrator prompt (UAC).';
    const state = !d ? (st.error ? `Self-test status not read: ${display(st.error)}` : 'Self-test status not read yet (load "Drive info & erase plan").') : !log ? `Self-test log not read${d.error ? `: ${display(d.error)}` : '.'}`
      : log.current === 'none' ? 'No self-test running' : `${KIND_NAME[log.current] ?? `Self-test (${log.current})`}${KIND_NAME[log.current] ? ' self-test' : ''} running: ${Number(log.currentPercent) || 0}% done`;
    // A failed poll keeps the last state on screen, marked as not current.
    q('#st-status').textContent = d && st.error ? `${state} (not current: ${display(st.error)})` : state;
    const mins = d?.extendedMinutes ?? d?.readiness?.extendedMinutes ?? null;
    q('#st-short').textContent = 'Short (about 2 minutes)';
    q('#st-extended').textContent = mins ? `Extended (about ${group(mins)} minutes)` : 'Extended';
    q('#st-abort').textContent = 'Abort';
    const canStart = Boolean(d?.readiness?.canStart), off = st.busy || !selected?.id || !snapshotId;
    q('#st-short').disabled = q('#st-extended').disabled = off || !canStart;
    q('#st-abort').disabled = off || !running();
    const why = d?.readiness && !d.readiness.canStart ? `Cannot start: ${(d.readiness.reasons ?? []).join('; ')}` : '';
    q('#st-reason').textContent = why; q('#st-reason').hidden = !why;
    // Screen readers: the reason a start button is disabled, and that a request is in flight.
    for (const b of ['#st-short', '#st-extended']) { if (why) q(b).setAttribute('aria-describedby', 'st-reason'); else q(b).removeAttribute('aria-describedby'); }
    q('#st-block').setAttribute('aria-busy', st.busy ? 'true' : 'false');
    const box = q('#st-results'); box.replaceChildren();
    const rows = (log?.results ?? []).slice(0, 5);
    if (!log) return;
    if (!rows.length) { const p = document.createElement('p'); p.className = 'erase-hint'; p.textContent = 'No earlier self-test results.'; box.append(p); return; }
    const lba = rows.some((r) => r.failingLba != null && r.failingLba !== '');
    const table = document.createElement('table'); table.className = 'mtable';
    const tr = (cells, tag) => { const row = document.createElement('tr'); for (const c of cells) { const cell = document.createElement(tag); cell.textContent = c; row.append(cell); } return row; };
    const thead = document.createElement('thead'); thead.append(tr(['Type', 'Result', 'Power-on hours', ...(lba ? ['Failing LBA'] : [])], 'th'));
    const tbody = document.createElement('tbody');
    for (const r of rows) tbody.append(tr([KIND_NAME[r.code] ?? String(r.code ?? '?'), cap(r.result), group(r.powerOnHours ?? '?'), ...(lba ? [r.failingLba != null && r.failingLba !== '' ? group(r.failingLba) : '—'] : [])], 'td'));
    table.append(thead, tbody); box.append(table);
  }
  async function loadSelfTest({ poll = false } = {}) {
    if (!selected?.id || !snapshotId || !isNvme() || st.inFlight) return;
    const target = selected; st.inFlight = true; st.for = target.id;
    let busy = false, ended = false;
    try {
      const r = await fetch(`/api/selftest?device=${encodeURIComponent(target.id)}&snapshot=${encodeURIComponent(snapshotId)}${poll ? '&poll=1' : ''}`, { headers: SH });
      const d = await r.json();
      if (r.status === 429) busy = true; // a read is still running; the next tick (or load) tries again
      else if (!r.ok) throw Error(d.error || `HTTP ${r.status}`);
      else if (poll && st.data) { ended = running() && d.log?.current === 'none'; st.data = { ...st.data, log: d.log }; st.error = null; }
      else { st.data = d; st.error = null; }
    } catch (e) { st.error = e.message || 'request failed'; }
    finally { st.inFlight = false; }
    if (selected !== target) return;
    // Not read this time: the next drive-info load retries; a running test keeps being polled, so the
    // status recovers once the inventory is refreshed (the snapshot expires after 30 minutes).
    if (busy || st.error) st.for = null;
    if (running()) startPoll(); else stopPoll();
    renderSelfTest();
    if (ended && selected === target) await loadSelfTest(); // refresh readiness once the test has ended
  }
  async function sendSelfTest(kind) {
    if (!selected?.id || !snapshotId || st.busy) return;
    const target = selected, name = KIND_NAME[kind];
    st.busy = true; renderSelfTest();
    q('#st-note').textContent = st.data?.platform === 'linux' ? 'Sending to the drive…' : 'Waiting for the Windows administrator prompt (UAC). Approve it to send the self-test command; no data is changed.';
    try {
      const r = await fetch('/api/selftest', { method: 'POST', headers: { ...SH, 'Content-Type': 'application/json', ...(await session()) }, body: JSON.stringify({ snapshot: snapshotId, device: target.id, kind }) });
      const d = await r.json(); if (selected !== target) return;
      if (!r.ok || !d.ok) throw Error(d.error || `HTTP ${r.status}`);
      q('#st-note').textContent = kind === 'abort' ? 'Self-test aborted.' : `${name} self-test started.`;
      if (d.log && st.data) st.data = { ...st.data, log: d.log };
    } catch (e) { if (selected === target) q('#st-note').textContent = `${kind === 'abort' ? 'Abort not done' : `${name} self-test not started`}: ${display(e.message)}`; }
    finally { st.busy = false; }
    if (selected !== target) return;
    renderSelfTest();
    await loadSelfTest();
  }
  q('#st-short').addEventListener('click', () => sendSelfTest('short'));
  q('#st-extended').addEventListener('click', () => sendSelfTest('extended'));
  q('#st-abort').addEventListener('click', () => sendSelfTest('abort'));
  document.addEventListener('fe:select', () => { stopPoll(); st.for = null; st.data = null; st.error = null; st.busy = false; q('#st-note').textContent = ''; setTimeout(renderSelfTest, 0); });
  document.addEventListener('fe:plan', () => setTimeout(() => { if (selected?.id && isNvme() && st.for !== selected.id) loadSelfTest(); }, 0));
  renderSelfTest();
  q('#tool-elevated').addEventListener('click', readElevated);
  q('#tool-psid').addEventListener('click', () => { document.dispatchEvent(new CustomEvent('fe:choose', { detail: 'tcg-psid-revert' })); q('#erase-section')?.scrollIntoView({ behavior: 'smooth' }); });
  q('#tool-monitor').addEventListener('click', () => { q('#monitor')?.scrollIntoView({ behavior: 'smooth' }); if (window.flashEraserMonitor && !window.flashEraserMonitor.running()) window.flashEraserMonitor.start(); });
  document.addEventListener('fe:select', () => { elevated = null; q('#tools-status').textContent = ''; setTimeout(render, 0); });
  document.addEventListener('fe:plan', () => setTimeout(render, 0));
  render();
})();
