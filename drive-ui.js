// The SATA and SAS parts of the erase panel: the temporary password before it is set, and the Recovery panel.
// erase-ui.js hands every job answer to window.flashEraserDrive.status. The password is only ever put into the page's
// own text: never the address, storage, title, console or a file.
(() => {
  const q = (s) => document.querySelector(s);
  const H = { 'X-Flash-Eraser-Request': 'erase' };
  const session = () => window.flashEraserSession.headers();
  const post = async (url, body) => fetch(url, { method: 'POST', headers: { ...H, 'Content-Type': 'application/json', ...(await session()) }, body: JSON.stringify(body) });

  // ---- the temporary password ----
  let held = null, asking = false; // held: { job, showing }

  function hideSecret() { held = null; q('#erase-secret').hidden = true; q('#secret-text').textContent = ''; q('#secret-file').textContent = ''; }

  async function showSecret(job, waiting) {
    if (asking) return;
    asking = true;
    try {
      const r = await post('/api/erase/secret', { id: job });
      if (!r.ok) return;
      const s = await r.json();
      held = { job, showing: s.showing };
      q('#secret-text').textContent = s.password;
      q('#secret-file').textContent = s.file ?? 'the job folder of the app';
      q('#secret-gone').hidden = true; q('#secret-live').hidden = false; q('#erase-secret').hidden = false;
      // Told to the job only once the page has drawn it.
      if (waiting) await new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done)));
      if (waiting && held?.job === job) await post('/api/erase/secret', { id: job, shown: true, showing: s.showing });
    } finally { asking = false; }
  }

  // ---- what the panel knows ----
  let history = [], last = null; // last: the newest ended job answer for the selected drive
  let readThen = null; // the drive reading the page showed when that job ended

  async function loadHistory() {
    try { history = (await (await fetch('/api/erase/jobs', { headers: H })).json()).jobs ?? []; } catch { history = []; }
  }

  const same = (a, b) => String(a ?? '').trim().toUpperCase() === String(b ?? '').trim().toUpperCase();
  const mine = (r) => r.family && !r.resolvedBy && (same(r.device?.serial, selected?.serial) || r.device?.path === selected?.path);
  const interrupted = () => history.find((r) => mine(r) && r.state === 'interrupted');
  // What the newest job of this drive said, also after the page or the server was started again.
  const newest = () => last?.result ?? history.find((r) => mine(r) && r.action !== 'inspect' && r.result)?.result ?? null;

  const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };
  const button = (label, run, cls = 'recover-act') => { const b = el('button', cls, label); b.type = 'button'; b.addEventListener('click', run); return b; };

  let steps = null, again = 'Erase again';
  const fields = () => ({ identifier: q('#recover-master').checked ? 'master' : 'user', value: q('#recover-password').value, hex: q('#recover-hex').checked });

  async function recover(action, extra = {}) {
    const d = window.flashEraserConfirm.drive(); if (!d) return;
    const body = { snapshot: snapshotId, device: selected.id, action, expected: d.expected, ...extra };
    // With a saved password as well, an empty field means: use the saved one.
    const foreign = q('#recover-foreign');
    if (!foreign.hidden && (q('#recover-password').value || !foreign.dataset.saved) && (action === 'unlock-disable' || action === 'erase-again')) {
      const f = fields();
      Object.assign(body, { identifier: f.identifier }, f.hex ? { passwordHex: f.value } : { password: f.value });
      q('#recover-password').value = '';
    }
    q('#recover-status').textContent = 'Starting…';
    try {
      const r = await post('/api/erase/recover', body);
      const answer = await r.json();
      if (!r.ok) throw Error(answer.error || `HTTP ${r.status}`);
      q('#recover-status').textContent = '';
      window.flashEraserErase.watch(answer.jobId);
    } catch (e) { q('#recover-status').textContent = `Not started: ${display(e.message)}`; }
  }

  function updateAgain() {
    if (!steps) return;
    const d = steps.show();
    steps.enable(!q('#recover-again').hidden);
    const drive = d ? (again === 'Erase again' ? `Erase again ${d.name}` : `Erase ${d.name} with this password`) : again;
    q('#recover-go').textContent = d ? `${drive}: ${d.model}, serial ${d.serial}` : again;
    q('#recover-go').disabled = !steps.done();
  }

  // IDENTIFY word 128 bit 8: the security level in use is Maximum.
  const maximum = (caps) => (parseInt(caps.sections?.identify?.raw?.slice(514, 516) ?? '0', 16) & 1) === 1;

  function render() {
    const panel = q('#erase-recover');
    const caps = selectedCapabilities, plan = caps?.erasePlan;
    const sec = plan?.ataSecurity, stopped = selected && interrupted();
    const next = last?.result?.nextActions ?? [];
    const scsi = Boolean(caps?.scsi), ata = caps?.ataErase !== undefined && !scsi;
    const state = selected ? newest() : null;
    const offline = state?.diskOffline === true, unread = state?.diskOffline === null, doubt = state?.passwordInDoubt === true;
    const show = Boolean(selected && plan && (ata || scsi) && ((sec && sec.state !== 'ready') || stopped || next.length || offline || unread));
    panel.hidden = !show;
    // The line under the route list depends on whether this panel shows and on what it offers.
    if (!show) { window.flashEraserErase?.update?.(); return; }

    // A job that took the password off leaves the reading on the page behind: what it says about the lock is old.
    const stale = Boolean(last && readThen === caps && (last.result?.passwordRemoved === true || (last.action === 'erase-again' && last.result?.ok === true)));
    const locked = !stale && sec && (sec.state === 'locked' || sec.state === 'password-set');
    const saved = caps.savedPassword === true;
    const lines = [], acts = [];
    const label = plan.methods.find((m) => /^(ata|scsi)-/.test(m.method) && m.experimental)?.experimental;
    if (label) lines.push(`${label.replace(/\.$/, '')}.`);
    if (stale) lines.push('The drive was read before this job removed its password. Read again shows its state now.');
    else if (sec && sec.state !== 'ready') lines.push(sec.text);
    if (stopped) lines.push('A job for this drive was interrupted. "Check the drive" reads its state and finishes the job; it erases nothing.');
    if (last?.result?.instructions && !lines.includes(last.result.instructions)) lines.push(last.result.instructions);
    if (last?.result?.notice) lines.push(last.result.notice);
    if (unread) lines.push('Whether the disk is offline in this system could not be read. “Check the drive” reads it again.');
    if (offline) lines.push('The disk is offline in this system. “Check the drive” reads its state and brings it online when that is safe.');
    const checking = stopped || offline || unread || next.includes('settle') || next.includes('wait');
    // Saved blocks can be written back by Check the drive, by unlocking and at the start of a new erase.
    if (caps.savedUnchecked === true) lines.push('It may not be possible to check who wrote the saved blocks, because of the file system they are on.');
    // A password can be typed when the app has none for this drive, or the last job asked for one.
    const typed = locked && (!saved || next.includes('enter-password'));
    // The job's own instructions may already say which password is in doubt, and how many tries the drive allows.
    const told = (words) => lines.some((l) => l.includes(words));
    if (locked && !(doubt && told('may be the one of job'))) lines.push(doubt ? 'The saved password of an earlier job may or may not be the one on this drive. The button below tries it once; or type the password.' : typed ? (saved ? 'The saved password is not known to be the one on this drive. Type the password someone set on it.' : 'This app has no saved password for this drive. Type the password someone set on it.') : 'This app saved the password it set on this drive and uses it here.');
    if (checking) acts.push(button('Check the drive', () => recover('settle', stopped ? { jobId: stopped.id } : {})));
    if (sec && !locked && sec.state !== 'ready' || stale || next.includes('read-again')) acts.push(button('Read again', () => q('#capabilities').click()));
    if (locked) acts.push(button(doubt ? 'Unlock and remove with that password (one try counts)' : 'Unlock and remove the password', () => recover('unlock-disable')));
    if (scsi && next.includes('run-again') && plan.methods.some((m) => m.available) && !lines.some((l) => /new erase/i.test(l))) lines.push('Start a new erase from the choices below.');

    // "Read again" never stands alone: the line beside it says what reading again is for.
    if (next.includes('read-again') && lines.length === (label ? 1 : 0)) lines.push(last?.result?.unitsChanged === true ? 'The list of disks changed since the confirmation. Read again shows the list to confirm.' : 'Read again reads the drive as it is now.');
    q('#recover-text').replaceChildren(...lines.map((t) => el('p', '', t)));
    q('#recover-foreign').hidden = !typed;
    q('#recover-foreign').dataset.saved = saved ? 'yes' : '';
    q('#recover-level').textContent = `This drive is at security level ${maximum(caps) ? 'Maximum: the master password can only erase it' : 'High: the user or the master password unlocks and erases it'}.${told('wrong unlock tries') ? '' : ' It allows 5 wrong unlock tries, then takes no more until its power is cycled.'}`;
    q('#recover-again').hidden = !locked;
    again = saved || history.some((r) => r.family && r.action === 'erase' && same(r.device?.serial, selected.serial)) ? 'Erase again' : 'Erase with this password';
    q('#recover-what').textContent = again;
    if (locked) {
      const enhanced = plan.methods.some((m) => m.method === 'ata-security-erase-enhanced' && m.deviceSupport !== false) && caps.ataErase?.security?.enhancedErase;
      q('#recover-method').textContent = enhanced ? 'Enhanced Security Erase' : 'Security Erase';
      q('#recover-go').dataset.method = enhanced ? 'ata-security-erase-enhanced' : 'ata-security-erase';
    }
    q('#recover-buttons').replaceChildren(...acts);
    q('#recover-buttons').hidden = !acts.length;
    updateAgain();
    window.flashEraserErase?.update?.();
  }

  // One job answer of the selected drive.
  function status(st) {
    if (!st.family) return;
    if (st.passwordWaiting) showSecret(st.id, true);
    else if (st.passwordKept && held?.job !== st.id) showSecret(st.id, false);
    if (st.state !== 'running') {
      last = st;
      readThen = selectedCapabilities;
      render();
      if (held && !st.passwordKept) {
        // Shown once; the drive no longer has it.
        q('#secret-text').textContent = ''; q('#secret-file').textContent = ''; q('#secret-live').hidden = true; q('#secret-gone').hidden = false; held = null;
      }
      loadHistory().then(render);
    }
  }

  steps = window.flashEraserConfirm.create('recover', () => updateAgain());
  q('#recover-go').addEventListener('click', () => {
    if (!steps.done()) return;
    const confirm = steps.word(), method = q('#recover-go').dataset.method;
    steps.clear(); updateAgain();
    recover('erase-again', { method, confirm });
  });
  document.addEventListener('fe:select', () => { last = null; hideSecret(); q('#recover-password').value = ''; q('#recover-status').textContent = ''; setTimeout(() => loadHistory().then(render), 0); });
  document.addEventListener('fe:plan', () => setTimeout(() => loadHistory().then(render), 0));
  // Whether the panel shows, and for the drive this job ran on.
  const shows = (st) => !q('#erase-recover').hidden && Boolean(selected) && (st.serial ? same(st.serial, selected.serial) : st.path === selected.path);
  window.flashEraserDrive = { status, render, shows };
})();
