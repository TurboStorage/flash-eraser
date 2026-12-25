// Start screen. A Windows session without administrator rights cannot erase, so it says so when the
// window opens and offers to restart. Shows nothing by itself if the server's answer is not clear. The
// button in the header opens the same screen. Restarting starts a second Flash Eraser through UAC; this
// window closes only after the server reports that the second one has opened its page.
(() => {
  const q = (s) => document.querySelector(s);
  const screen = q('#admin-start'), restart = q('#admin-restart'), later = q('#admin-continue'), status = q('#admin-status'), header = q('#enable-erase-btn');
  let waiting = false;

  async function offer() {
    try {
      const o = await (await fetch('/api/drive/options', { headers: { 'X-Flash-Eraser-Request': 'drive' } })).json();
      if (o.platform === 'linux') header.hidden = true;
      if (o.platform === 'win32' && o.elevated === false && !screen.open) screen.showModal();
    } catch { /* the app itself reports a server that does not answer */ }
  }

  async function restartAsAdministrator() {
    if (waiting) return;
    waiting = true; restart.disabled = true; later.disabled = true;
    status.textContent = 'Waiting for Flash Eraser to open as administrator.';
    try {
      const r = await fetch('/api/elevate', { method: 'POST', headers: { 'X-Flash-Eraser-Request': 'elevate' } });
      const d = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(d.error || 'Flash Eraser did not open as administrator.');
      waiting = false; restart.hidden = true; later.hidden = true; header.hidden = true;
      if (d.busy) { status.textContent = 'Flash Eraser is open as administrator. A job is still running in this window; close it when the job ends.'; return; }
      // A browser tab may refuse to close itself, so the text says what happened.
      status.textContent = 'Flash Eraser is open as administrator. You can close this window.';
      window.close();
    } catch (e) {
      waiting = false; restart.disabled = false; later.disabled = false;
      status.textContent = e.message; restart.focus?.();
    }
  }

  restart.addEventListener('click', restartAsAdministrator);
  later.addEventListener('click', () => screen.close());
  header.addEventListener('click', () => { status.textContent = ''; if (!screen.open) screen.showModal(); });
  // Esc while Windows is asking: the answer needs this screen. A browser lets a second Esc through even
  // when the first is refused, so the screen opens again.
  screen.addEventListener('cancel', (e) => { if (waiting) e.preventDefault(); });
  screen.addEventListener('close', () => { if (waiting) screen.showModal(); });
  offer();
})();
