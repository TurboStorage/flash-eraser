// Guided erase panel. Shows the selected drive's routes, strongest first, with the NIST level,
// availability and blockers in plain words; takes the confirmation (confirm-ui.js); starts the job on
// the local server (only when it was started with --allow-erase); follows progress beside the
// live monitor; offers the erase certificate. Uses app.js globals (selected, selectedCapabilities,
// snapshotId, display) and the fe:select / fe:plan events app.js dispatches.
(() => {
  const q = (s) => document.querySelector(s);
  const H = { 'X-Flash-Eraser-Request': 'erase' };
  let mode = { enabled: false, guided: [] }, standard = null, readBack = 'sample', chosen = null, jobId = null, poll = null;
  // Records written before script errors were shortened hold the whole command line: show the first line only.
  const brief = (t) => { const s = String(t ?? '').split('\n')[0]; return s.length > 300 ? `${s.slice(0, 300)}…` : s; };
  const steps = window.flashEraserConfirm.create('erase', () => update());
  const session = () => window.flashEraserSession.headers();
  const LEVEL = { purge: 'PURGE', clear: 'CLEAR' };

  async function loadMode() {
    try { mode = await (await fetch('/api/erase/mode', { headers: H })).json(); } catch { mode = { enabled: false, guided: [] }; }
    q('#erase-mode').textContent = mode.enabled ? 'Erase is enabled in this session (administrator). Every job reads the drive again first and stops if it is not the one shown.' : 'Erase is off in this session. Routes are shown as a dry run. To erase, start Flash Eraser as administrator with --allow-erase.';
    q('#erase-mode').className = mode.enabled ? 'erase-mode on' : 'erase-mode';
    if (mode.enabled) resume(await history());
    if (mode.enabled) { const b = document.querySelector('.topbar .badge'); if (b) b.textContent = 'ERASE ENABLED'; const u = q('#enable-erase-btn'); if (u) u.hidden = true; const n = q('#notice'); if (n) { n.classList.add('erase-on'); n.querySelector('strong').textContent = 'Erase enabled (administrator session)'; n.querySelector('span').textContent = 'This session can erase drives. Every erase needs three steps: type ERASE, slide to the end, press the button. The drive\'s serial is checked again right before the first command. Reading and dry-run plans do not erase or write user data.'; } }
    render();
  }
  const startable = (m) => m.available && (!mode.guided.length || mode.guided.includes(m.method));
  function render() {
    const box = q('#erase-routes'); box.replaceChildren();
    const plan = selectedCapabilities?.erasePlan;
    q('#erase-section').hidden = !selected && !jobId;
    q('#erase-title').textContent = selected ? display(selected.shownModel || selected.model || selected.path || '') : '';
    if (!plan) { const p = document.createElement('p'); p.className = 'erase-hint'; p.textContent = selected ? 'Load "Drive info & erase plan" to see this drive\'s routes.' : ''; box.append(p); update(); return; }
    // A check that could not be made is said where an erase can start: reading the boot entries takes the same rights.
    const notice = selected?.systemNotice;
    if (notice && (mode.enabled || !notice.unread)) { const p = document.createElement('p'); p.className = 'erase-warn system-notice'; p.textContent = [notice.title, ...(notice.found ?? [])].map((line) => display(line)).join(' · '); box.append(p); }
    const groups = new Map();
    for (const [tested, label] of [[true, 'Tested on hardware'], [false, 'Experimental: not yet proven on a real drive']]) {
      const group = document.createElement('section'); group.className = 'erase-route-group';
      const heading = document.createElement('h4'); heading.textContent = label; group.append(heading);
      if (tested) { const note = document.createElement('small'); note.textContent = 'Limited to the specific runs recorded in hardware validation.'; group.append(note); }
      groups.set(tested, group); box.append(group);
    }
    // In each group: the routes that can be started, then those something stands in the way of, then those the drive
    // or the app does not have. The plan's order, strongest first, holds within each.
    const rank = (m) => (startable(m) ? 0 : m.deviceSupport === false && !/^ata-/.test(m.method) ? 2 : 1);
    for (const m of [...plan.methods].sort((a, b) => rank(a) - rank(b))) {
      const guided = mode.guided.includes(m.method), can = m.available && guided && mode.enabled;
      const row = document.createElement('label'); row.className = `erase-route${m.available ? '' : ' blocked'}`;
      const radio = document.createElement('input'); radio.type = 'radio'; radio.name = 'erase-method'; radio.value = m.method; radio.disabled = !can; radio.checked = chosen === m.method && can;
      radio.addEventListener('change', () => { chosen = m.method; steps.clear(); update(); });
      const body = document.createElement('span'); body.className = 'erase-route-body';
      const title = document.createElement('strong'); title.textContent = m.label;
      const lvl = document.createElement('em'); lvl.className = `lvl ${m.assurance}`; lvl.textContent = LEVEL[m.assurance] ?? '—';
      const state = document.createElement('small');
      state.textContent = m.available ? (guided ? (mode.enabled ? `✔ Available${m.scope ? ` · ${m.scope}` : ''}` : '✔ Available (erase is off in this session)') : '✔ Available from the command line only for now') 
        // Unknown is not a blocker: a support question the drive did not answer prints as "not known",
        // beside any real blockers.
        : [m.blockers.length ? `✖ ${m.blockers.join(' ')}` : null, m.supportUnknown || !m.blockers.length ? `? Not known yet: ${m.supportUnknown ?? 'support could not be read'}` : null].filter(Boolean).join(' ');
      title.append(' ', lvl); body.append(title, state);
      if (m.systemNote) { const n = document.createElement('small'); n.className = 'erase-warn'; n.textContent = m.systemNote; body.append(n); }
      if (m.hardwareNotice) { const n = document.createElement('small'); n.className = 'erase-warn'; n.textContent = m.hardwareNotice; body.append(n); }
      const notes = (m.warnings ?? []).filter((w) => w !== m.hardwareNotice);
      // Visible for every row, available or blocked: the erase-time line and the other notes sit under the blocker.
      if (notes.length) { const w = document.createElement('small'); w.className = 'erase-warn'; w.textContent = notes.join(' '); body.append(w); }
      if (m.standards && m.available) {
        const wrap = document.createElement('span'); wrap.className = 'erase-standard';
        const lab = document.createElement('label'); lab.textContent = 'Standard '; lab.htmlFor = 'erase-standard';
        const sel = document.createElement('select'); sel.id = 'erase-standard'; sel.disabled = !can;
        for (const s of m.standards.list) { const o = document.createElement('option'); o.value = s.id; o.textContent = `${s.name}${s.estimatedHours != null ? ` · about ${s.estimatedHours} h` : ''}`; o.selected = s.id === (standard ?? m.standards.default); sel.append(o); }
        const info = document.createElement('small'); info.className = 'erase-standard-info';
        const show = () => { const s = m.standards.list.find((x) => x.id === sel.value); standard = s.id; info.textContent = `${s.origin}. Passes: ${s.sequence.join(', ')}; the last pass is read back. ${s.experimental ? `${s.experimental}. ` : ''}${s.passes > 1 ? `${s.passes} full drive writes of wear. ` : ''}${s.note ?? ''} ${m.assurance === 'clear' ? 'Assurance stays NIST SP 800-88 Clear' : 'No NIST SP 800-88 class here: hidden sectors were not checked, or some were found. That stays'} whatever the pass count; on flash, more passes add wear, not security.`; };
        // Read-back after the last pass: sampled, every block, or the capacity check (fake capacity and
        // misdirected writes); the capacity check needs a random last pass.
        const rbLab = document.createElement('label'); rbLab.textContent = 'Read-back '; rbLab.htmlFor = 'erase-readback';
        const rb = document.createElement('select'); rb.id = 'erase-readback'; rb.disabled = !can;
        const rbInfo = document.createElement('small'); rbInfo.className = 'erase-standard-info';
        const RB = { sample: ['Sampled (first and last 64 MiB plus random blocks)', 'Fast; proves this run\'s data landed where sampled.'], full: ['Every block', 'Reads the whole drive back once more; takes as long as one pass.'], capacity: ['Capacity check (every block, finds fake capacity)', 'Reads every block back and tells a fake-capacity or misdirecting drive by what each wrong block holds; takes as long as one pass.'] };
        const fillRb = () => { const s = m.standards.list.find((x) => x.id === sel.value), randomLast = s?.sequence?.at(-1) === 'random'; rb.replaceChildren(); if (readBack === 'capacity' && !randomLast) readBack = 'sample';
          for (const [k, [label]] of Object.entries(RB)) { if (k === 'capacity' && !randomLast) continue; const o = document.createElement('option'); o.value = k; o.textContent = label; o.selected = k === readBack; rb.append(o); }
          rbInfo.textContent = RB[readBack][1] + (readBack === 'capacity' && m.standards.capacityExperimental ? ` ${m.standards.capacityExperimental}.` : '') + (randomLast ? '' : ' The capacity check needs a standard that ends with a random pass.'); };
        rb.addEventListener('change', () => { readBack = rb.value; fillRb(); steps.clear(); update(); });
        sel.addEventListener('change', () => { show(); fillRb(); steps.clear(); update(); }); show(); fillRb();
        lab.append(sel); rbLab.append(rb); wrap.append(lab, info, rbLab, rbInfo); body.append(wrap);
      }
      row.append(radio, body); groups.get(m.hardwareTested === true).append(row);
    }
    // A group with no route of this drive is not drawn.
    for (const g of groups.values()) if (!g.querySelector('.erase-route')) g.remove();
    if (plan.recommended) { const r = document.createElement('p'); r.className = 'erase-hint'; const m = plan.methods.find((x) => x.method === plan.recommended); r.textContent = `Recommended: ${m?.label ?? plan.recommended}.${m?.experimental ? ` ${m.experimental.replace(/\.$/, '')}.` : ''}`; box.prepend(r); }
    update();
  }
  // Why nothing can be started. What stands in the way of every route the drive has is named; the Recovery panel is
  // pointed at only when it has something to press that can change what is in the way.
  function noRoute(methods) {
    const rows = methods.filter((m) => m.deviceSupport !== false), every = rows[0]?.blockers?.find((b) => rows.every((m) => m.blockers.includes(b)));
    const helps = !q('#erase-recover').hidden && !(q('#recover-buttons').hidden && q('#recover-again').hidden);
    const why = every ?? (helps ? 'Use the Recovery panel above.' : rows.length ? 'The reasons are at the routes.' : null);
    return why ? `No route can be started now. ${why}` : 'No route can be started now.';
  }
  function update() {
    const d = steps.show(), m = selectedCapabilities?.erasePlan?.methods.find((x) => x.method === chosen), needPsid = chosen === 'tcg-psid-revert';
    const extra = chosen === 'overwrite' && m?.standards ? (m.standards.list.find((s) => s.id === (standard ?? m.standards.default))?.experimental ?? (readBack === 'capacity' ? m.standards.capacityExperimental : null)) : null, label = m?.experimental ?? extra;
    const psidOk = !needPsid || /^[\x21-\x7e]{8,64}$/.test(q('#erase-psid').value.trim()), ready = Boolean(mode.enabled && m && d?.serial && !jobId);
    q('#erase-lock').hidden = !ready; steps.enable(ready);
    q('#erase-psid-row').hidden = !(needPsid && ready);
    q('#erase-destroys').textContent = ready ? `DESTROYS ALL DATA on ${d.name} (${d.model}, serial ${d.serial}) with ${m.label}. Flash Eraser checks the serial again and refuses the system disk and a drive in use before the first command.${label ? ` ${label}.` : ''}${m.systemNote ? ` ${m.systemNote}` : ''}${m.unitsText ? ` ${m.unitsText}` : ''}` : '';
    if (selectedCapabilities?.savedUnchecked === true) q('#erase-destroys').textContent += ' Saved blocks of an earlier job may be written back first, and it may not be possible to check who wrote them, because of the file system they are on.';
    q('#erase-pick').textContent = !mode.enabled || jobId || ready || !selectedCapabilities?.erasePlan ? '' : !d?.serial ? 'This drive reports no serial; erase is refused.'
      : !selectedCapabilities.erasePlan.methods.some(startable) ? noRoute(selectedCapabilities.erasePlan.methods) : 'Choose a route above to erase this drive.';
    q('#erase-go').textContent = ready ? `Erase ${d.name}: ${d.model}, serial ${d.serial}` : 'Erase';
    q('#erase-go').disabled = !(ready && steps.done() && psidOk);
  }
  async function go() {
    if (q('#erase-go').disabled) return;
    const method = chosen, label = selectedCapabilities.erasePlan.methods.find((m) => m.method === chosen)?.label;
    const confirm = steps.word(), shown = window.flashEraserConfirm.drive().expected, units = selectedCapabilities.erasePlan.methods.find((m) => m.method === chosen)?.otherUnits;
    const expected = units ? { ...shown, otherUnits: units } : shown;
    const body = JSON.stringify({ snapshot: snapshotId, device: selected.id, method: chosen, confirm, expected, ...(chosen === 'tcg-psid-revert' ? { psid: q('#erase-psid').value.trim() } : {}), ...(chosen === 'overwrite' && standard ? { standard, verify: readBack } : {}) });
    steps.clear(); update(); q('#erase-status').textContent = `Starting: ${label}…`;
    try {
      const r = await fetch('/api/erase', { method: 'POST', headers: { ...H, 'Content-Type': 'application/json', ...(await session()) }, body });
      const d = await r.json(); if (!r.ok) { const err = Error(d.error || `HTTP ${r.status}`); err.selfTest = d.selfTestRunning ?? null; throw err; }
      jobId = d.jobId; q('#erase-psid').value = ''; update();
      // Nothing else is sent to a SATA or SAS drive while it is erased, so no monitor is started for one.
      const alone = /^(ata|scsi)-/.test(method);
      if (alone) document.querySelector('#monitor-stop')?.click();
      else if (window.flashEraserMonitor && !window.flashEraserMonitor.running()) window.flashEraserMonitor.start();
      watch();
    } catch (e) { q('#erase-status').textContent = `Not started: ${display(e.message)}`; q('#erase-abort-selftest').hidden = !e.selfTest; update(); }
  }
  function watch() { clearInterval(poll); poll = setInterval(follow, 1000); return follow(); }
  // A page opened or reloaded while this server runs a job picks the job up again (a job of another process has a note).
  function resume(list) { const j = list?.find((x) => x.state === 'running' && !x.note); if (j && !jobId) { jobId = j.id; q('#erase-section').hidden = false; q('#tab-tools-erase').click(); update(); return watch(); } return null; }
  // Stop: only for a job the server says can stop. Two clicks, because a stopped overwrite cannot be continued.
  let armed = null;
  const disarm = () => { clearTimeout(armed); armed = null; q('#erase-stop').textContent = 'Stop the overwrite'; };
  function stopRow(st) {
    const run = st.state === 'running', inside = run && !st.canStop && !st.stopping && st.live?.stages?.at(-1)?.id === 'erase';
    q('#erase-stop-row').hidden = !(st.keepPowered || (run && (st.canStop || st.stopping || inside))); q('#erase-stop').hidden = !st.canStop; q('#erase-stop').disabled = Boolean(st.stopping);
    if (!st.canStop || st.stopping) disarm();
    if (inside) q('#erase-stop-note').textContent = 'This erase runs inside the drive and cannot be stopped. Do not unplug it.';
    else if (st.stopping) q('#erase-stop-note').textContent = `Stopping: finishing the current chunk, then ${st.live?.route ? 'the job ends' : 'the disk comes back online'}.`;
    else if (armed === null && !/^Not stopped/.test(q('#erase-stop-note').textContent) || !run) q('#erase-stop-note').textContent = st.keepPowered ?? '';
  }
  q('#erase-stop').addEventListener('click', async () => {
    if (!jobId) return;
    if (armed === null) { q('#erase-stop').textContent = 'Click again to stop'; q('#erase-stop-note').textContent = 'The part not yet written keeps its old data. An overwrite cannot be continued later, only started again.'; armed = setTimeout(() => { disarm(); q('#erase-stop-note').textContent = ''; }, 6000); return; }
    disarm(); q('#erase-stop').disabled = true;
    try { const r = await fetch(`/api/erase/stop?id=${encodeURIComponent(jobId)}`, { method: 'POST', headers: { ...H, ...(await session()) } }); if (!r.ok) throw Error((await r.json().catch(() => ({}))).error || `HTTP ${r.status}`); follow(); }
    catch (e) { q('#erase-stop').disabled = false; q('#erase-stop-note').textContent = `Not stopped: ${display(e.message)}`; }
  });
  let asking = false, ended = null;
  // The drive can be too busy to give its temperature during the erase; one is read just after, so ask once more.
  async function lastReading(id) {
    if (ended !== id || jobId) return;
    try { const r = await fetch(`/api/erase/job?id=${encodeURIComponent(id)}`, { headers: H }); const st = r.ok ? await r.json() : null; if (st && ended === id && !jobId) window.flashEraserLive?.render(st); } catch { /* the view stays as it is */ }
  }
  async function follow() {
    if (!jobId || asking) return;
    asking = true;
    let st; try { const r = await fetch(`/api/erase/job?id=${encodeURIComponent(jobId)}`, { headers: H }); if (!r.ok) throw Error(`HTTP ${r.status}`); st = await r.json(); }
    catch (e) { q('#erase-status').textContent = `No answer from Flash Eraser about this job (${display(e.message)}). The erase may still be running; do not unplug the drive. Trying again.`; return; }
    finally { asking = false; }
    const live = window.flashEraserLive?.render(st) ?? false; stopRow(st);
    window.flashEraserDrive?.status(st);
    const bar = q('#erase-progress'), p = st.progress, passTxt = p?.passes > 1 ? ` pass ${p.pass} of ${p.passes}` : '';
    if (live) bar.hidden = true; else if (p?.size) { bar.hidden = false; bar.max = p.size; bar.value = p.written ?? 0; } else if (p?.of) { bar.hidden = false; bar.max = p.of; bar.value = p.verified ?? 0; } else if (st.state === 'running') { bar.hidden = false; bar.removeAttribute('value'); }
    const secs = st.startedAt ? Math.max(0, Math.round(((st.finishedAt ? Date.parse(st.finishedAt) : Date.now()) - Date.parse(st.startedAt)) / 1000)) : null, el = secs == null ? '' : ` · ${Math.floor(secs / 60)} min ${secs % 60} s`;
    q('#erase-status').textContent = st.state === 'running' && live ? `Running: ${st.label} · ${window.flashEraserLive.title(st)}` : st.state === 'running' ? `Running: ${st.label}${p?.phase ? ` · ${p.phase}${passTxt} ${p.size ? `${Math.round((100 * (p.written ?? 0)) / p.size)}%` : p.of ? `${Math.round((100 * (p.verified ?? 0)) / p.of)}%` : ''}` : ' · the drive is working; it reports no progress for this route'}${el}`
      : `${st.result?.stillRunning ? 'Still running in the drive' : `Finished (${st.state})`}: ${st.result?.result ?? st.result?.error ?? ''}`;
    if (st.state !== 'running') {
      const id = jobId;
      clearInterval(poll); poll = null; bar.hidden = true; jobId = null; ended = id; if (live) setTimeout(() => lastReading(id), 11000);
      q('#erase-cert-html').hidden = q('#erase-cert-json').hidden = !st.certificateReady;
      // A failed certificate build is shown here, where the certificate would be (st.certificateError, set by erase-jobs.js).
      q('#erase-cert-error').textContent = st.certificateError ?? ''; q('#erase-cert-error').hidden = !st.certificateError;
      q('#erase-cert-html').dataset.job = q('#erase-cert-json').dataset.job = id;
      update(); history();
      // The result's wording comes from the certificate's claim (assurance.js on the server), never from here.
      const left = (st.result?.savedBlocksNote ? ` · ${st.result.savedBlocksNote}` : '') + (st.result?.diskOffline === null ? ' · Whether the disks are offline is unknown.' : '');
      if (left) q('#erase-status').textContent += left;
      const claim = st.claim?.banner ? st.claim : st.certificateReady ? await claimOf(id) : null;
      if (claim) q('#erase-status').textContent = `${MARK[claim.tone] ?? '✖'} ${claim.banner}${st.result?.result || st.result?.error ? ` · ${after(claim.banner, st.result.result ?? st.result.error)}` : ''}${left}`;
    }
    if (st.live?.notice && !q('#erase-status').textContent.includes(st.live.notice)) q('#erase-status').textContent += ` · ${st.live.notice}`;
    // The label stays beside the live view and the result; a result text that already holds it is not repeated.
    if (st.experimental && !q('#erase-status').textContent.includes(st.experimental)) q('#erase-status').textContent += ` · ${st.experimental}`;
    const told = st.state !== 'running' && st.result?.result && st.result.instructions?.startsWith(st.result.result);
    if (told && !st.claim?.banner && window.flashEraserDrive?.shows(st)) {
      const added = [st.result.savedBlocksNote, st.result.diskOffline === null ? 'Whether the disks are offline is unknown.' : null, st.live?.notice, st.experimental].filter(Boolean);
      q('#erase-status').textContent = [`Finished (${st.state}). What to do is in the Recovery panel above.`, ...added].join(' · ');
    }
    showWarnings(st.state === 'running' ? [] : st.result?.warnings, st.result?.instructions);
  }
  // A job's warnings, one line each; one the status line already says is not repeated.
  const items = (texts) => texts.map((text) => { const li = document.createElement('li'); li.textContent = text; return li; });
  function showWarnings(warnings, instructions = '') {
    const said = q('#erase-status').textContent, list = q('#erase-warnings'), texts = (warnings ?? []).filter((w) => !said.includes(w) && !(said.includes('Whether the disks are offline is unknown.') && w.startsWith('Whether these disks are offline could not be read'))
      // The Recovery panel's instructions already speak of this job's password file.
      && !(instructions && instructions.includes(/^A password file of job (\S+) /.exec(w)?.[1]?.replace(/,$/, '') ?? '\0')));
    list.replaceChildren(...items(texts)); list.hidden = !texts.length;
  }
  // What follows a banner without saying its opening words again.
  const after = (banner, text) => {
    const head = /^([^:]+): /.exec(text)?.[1];
    if (!head || !banner.startsWith(`${head}:`)) return text;
    const rest = text.slice(head.length + 2);
    return rest.charAt(0).toUpperCase() + rest.slice(1);
  };
  const MARK = { ok: '✔', warn: '⚠', fail: '✖' };
  async function claimOf(id) {
    try { const r = await fetch(`/api/erase/certificate?id=${encodeURIComponent(id)}&format=json`, { headers: H }); if (!r.ok) return null; const c = await r.json(); return c?.schema === 2 && c.claim?.banner ? c.claim : null; } catch { return null; }
  }
  async function history() {
    let list = []; try { list = (await (await fetch('/api/erase/jobs', { headers: H })).json()).jobs ?? []; } catch { return []; }
    const ul = q('#erase-history-list'); ul.replaceChildren(); q('#erase-history').hidden = !list.length;
    for (const j of list.slice(0, 20)) {
      const li = document.createElement('li'); li.className = `hist ${j.state}`;
      li.textContent = `${j.startedAt ? new Date(j.startedAt).toLocaleString() : '?'} · ${j.label ?? j.method ?? '?'} · ${j.device?.shownModel || j.device?.model || ''} ${j.device?.serial ?? ''} · ${j.certificate?.schema === 2 && j.certificate.claim?.banner ? j.certificate.claim.banner : j.state}${j.note ? ` (${j.note})` : ''}${j.result?.result || j.result?.error ? ` · ${brief(j.result.result ?? j.result.error)}` : ''}`;
      if (j.result?.warnings?.length) { const notes = document.createElement('ul'); notes.append(...items(j.result.warnings)); li.append(notes); }
      ul.append(li);
    }
    return list;
  }
  async function cert(format) {
    const id = q(`#erase-cert-${format}`).dataset.job; if (!id) return;
    const r = await fetch(`/api/erase/certificate?id=${encodeURIComponent(id)}&format=${format}`, { headers: H }); if (!r.ok) return;
    const url = URL.createObjectURL(await r.blob()); const a = document.createElement('a'); a.href = url; a.download = `flash-eraser-certificate.${format}`; a.click(); setTimeout(() => URL.revokeObjectURL(url), 0);
  }
  // The Recovery panel's jobs are followed here as well.
  window.flashEraserErase = { update, watch: (id) => { jobId = id; update(); return watch(); } };
  document.addEventListener('fe:select', () => { chosen = null; ended = null; steps.clear(); showWarnings([]); q('#erase-psid').value = ''; q('#erase-cert-html').hidden = q('#erase-cert-json').hidden = true; q('#erase-cert-error').hidden = true; q('#erase-abort-selftest').hidden = true; setTimeout(render, 0); });
  // The refusal names a running self-test: the abort is the Tools panel's own button (with its state checks), reached from here.
  q('#erase-abort-selftest').addEventListener('click', () => { const t = q('#st-abort'); if (t) { t.scrollIntoView({ block: 'center' }); t.focus(); } });
  document.addEventListener('fe:plan', () => { steps.clear(); setTimeout(render, 0); });
  // From the Tools panel: choose a route if it is available here.
  document.addEventListener('fe:choose', (ev) => { const m = selectedCapabilities?.erasePlan?.methods.find((x) => x.method === ev.detail); if (m?.available && mode.guided.includes(m.method) && mode.enabled) chosen = m.method; steps.clear(); render(); if (!mode.enabled) q('#erase-status').textContent = 'Erase is off in this session; start Flash Eraser as administrator with --allow-erase to run a PSID revert.'; });
  q('#erase-psid').addEventListener('input', update);
  q('#erase-go').addEventListener('click', go);
  q('#erase-cert-html').addEventListener('click', () => cert('html'));
  q('#erase-cert-json').addEventListener('click', () => cert('json'));
  loadMode();
})();
