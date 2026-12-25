// The one confirmation for everything that destroys data: type ERASE exactly, slide to the end, then the button
// that names the drive can be pressed. Used by the erase panel and by Prepare for use. The page has the fields
// (#<id>-drive, #<id>-word, #<id>-slide, #<id>-steps, #<id>-go); this file fills them and holds the rule.
// Nothing is sent from here: the server and the executors check the word and the drive themselves (erase-confirm.js).
(() => {
  const WORD = 'ERASE', END = 100;
  const q = (s) => document.querySelector(s);
  const trim = (v) => (typeof v === 'string' ? v.trim() : '');

  // The selected drive as shown, and as sent with the request.
  function drive() {
    if (!selected) return null;
    const c = selectedCapabilities, identifySerial = trim(c?.identifyController?.serial) || trim(c?.sections?.identify?.identify?.strings?.serial?.text) || trim(c?.scsi?.identifySerial) || null;
    const n = /PhysicalDrive(\d+)$/.exec(selected.path ?? '')?.[1], vols = Array.isArray(selected.volumes) ? selected.volumes : [];
    // Windows lists each volume's \\?\Volume{...} path beside its letter; only the letters and folders say something.
    const letters = [...new Set(vols.flatMap((v) => v.mountpoints ?? []).filter((p) => p && !p.startsWith('\\\\?\\')).map((p) => p.replace(/^([A-Z]:)\\$/i, '$1')))];
    const expected = { model: selected.model ?? null, serial: selected.serial ?? null, uniqueId: selected.reportedUniqueId ?? null, identifySerial, size: selected.size ?? null, path: selected.path ?? null };
    return { name: n ? `Disk ${n}` : selected.path ?? '', model: trim(c?.identifyController?.model) || trim(selected.shownModel) || trim(selected.model) || 'Model not reported', serial: identifySerial || trim(selected.serial) || trim(selected.reportedUniqueId) || null,
      size: Number.isFinite(selected.size) ? capacity(selected.size) : 'not reported', letters, windows: Boolean(n), notice: selected.systemNotice ?? null, driver: selected.driverStack?.text ?? null, nativeDriver: selected.driverStack?.native === true, expected };
  }

  function facts(box, d) {
    box.replaceChildren(); if (!d) return;
    const cell = (label, value, cls = '') => { const w = document.createElement('div'), t = document.createElement('dt'), v = document.createElement('dd'); w.className = cls; t.textContent = label; v.textContent = display(value); w.append(t, v); box.append(w); return w; };
    cell(d.name, d.model, 'wide'); cell('Serial', d.serial ?? 'not reported', 'serial'); cell('Size', d.size); cell(d.windows ? 'Letters' : 'Mounted on', d.letters.join(' ') || 'none');
    if (d.driver) {
      const w = cell('Storage driver', d.driver, 'wide driver');
      if (d.nativeDriver) { const v = document.createElement('dd'); v.textContent = 'No erase has run on this driver yet, so it is experimental here. It is not blocked.'; w.append(v); }
    }
    // What the listing says is installed on the drive: the title, then what was found.
    if (d.notice) {
      const w = document.createElement('div'), t = document.createElement('dt'); w.className = 'wide system-notice'; t.textContent = display(d.notice.title); w.append(t);
      for (const line of d.notice.found ?? []) { const v = document.createElement('dd'); v.textContent = display(line); w.append(v); }
      box.append(w);
    }
  }

  // onChange runs after every step, so the panel can set its button.
  function create(id, onChange) {
    const word = q(`#${id}-word`), slide = q(`#${id}-slide`), status = q(`#${id}-steps`);
    let slid = 0, on = false;
    const typed = () => word.value === WORD, done = () => on && typed() && slid >= END;
    function show() {
      word.disabled = !on; slide.disabled = !on || !typed(); slide.value = String(slid);
      status.textContent = !on ? '' : !typed() ? `Type ${WORD} to start.` : slid < END ? 'Slide to the end to continue.' : 'Both steps done. Press the button to continue.';
    }
    const clear = () => { word.value = ''; slid = 0; show(); };
    let last = '';
    // The slide comes after the word: another text sends it back to its start.
    word.addEventListener('input', () => { if (word.value !== last) { last = word.value; slid = 0; } show(); onChange(); });
    slide.addEventListener('input', () => { slid = typed() ? Math.min(END, Math.max(0, Math.round(Number(slide.value)) || 0)) : 0; show(); onChange(); });
    // A refreshed device list has no drive selected: the panel turns the steps off.
    document.addEventListener('fe:refresh', () => { last = ''; clear(); onChange(); });
    show();
    return { done, clear: () => { last = ''; clear(); }, enable: (v) => { if (on !== Boolean(v)) { on = Boolean(v); last = ''; clear(); } }, show: () => { const d = drive(); facts(q(`#${id}-drive`), d); return d; }, word: () => (done() ? WORD : null) };
  }
  window.flashEraserConfirm = { create, drive };
})();
