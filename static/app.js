(function () {
  'use strict';
  const csrfMeta = document.querySelector('meta[name="csrf-token"]');
  const csrf = csrfMeta ? csrfMeta.content : '';

  function copyFrom(button, inputId) {
    const input = document.getElementById(inputId);
    if (!input) return;
    const value = input.value;
    if (!button.dataset.label) button.dataset.label = button.textContent;
    const done = () => {
      button.textContent = 'Copied';
      setTimeout(() => { button.textContent = button.dataset.label; }, 1500);
    };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(value).then(done).catch(() => {
        input.select();
        try { document.execCommand('copy'); done(); } catch (e) {}
      });
    } else {
      input.select();
      try { document.execCommand('copy'); done(); } catch (e) {}
    }
  }

  const copyNew = document.getElementById('copy-new-token');
  if (copyNew) copyNew.addEventListener('click', () => copyFrom(copyNew, 'new-token-url'));
  const copyExt = document.getElementById('copy-extension-url');
  if (copyExt) copyExt.addEventListener('click', () => copyFrom(copyExt, 'extension-url'));
  const copyGenerated = document.getElementById('copy-generated-password');
  if (copyGenerated) copyGenerated.addEventListener('click', () => copyFrom(copyGenerated, 'generated-password'));

  document.querySelectorAll('input[type="password"]').forEach((input) => {
    if (input.dataset.noPasswordToggle !== undefined) return;
    let wrap = input.closest('.password-wrap');
    let btn = wrap ? wrap.querySelector('.password-toggle') : null;
    if (!wrap) {
      wrap = document.createElement('span');
      wrap.className = 'password-wrap';
      input.parentNode.insertBefore(wrap, input);
      wrap.appendChild(input);
    }
    if (!btn) {
      btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'password-toggle';
      btn.setAttribute('aria-label', 'Show password');
      btn.setAttribute('aria-pressed', 'false');
      wrap.appendChild(btn);
    }
    if (btn.dataset.toggleBound === '1') return;
    btn.dataset.toggleBound = '1';
    btn.addEventListener('click', () => {
      const show = input.type === 'password';
      input.type = show ? 'text' : 'password';
      btn.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
      btn.setAttribute('aria-pressed', show ? 'true' : 'false');
    });
  });

  const googleBtn = document.querySelector('.google-btn');
  if (googleBtn) {
    googleBtn.addEventListener('click', (event) => {
      event.preventDefault();
      const width = 480;
      const height = 640;
      const left = window.screenX + Math.max(0, (window.outerWidth - width) / 2);
      const top = window.screenY + Math.max(0, (window.outerHeight - height) / 2);
      const popup = window.open(googleBtn.href, 'perfectlingua-google', `popup=yes,width=${width},height=${height},left=${left},top=${top}`);
      if (!popup) {
        window.location.href = googleBtn.href;
        return;
      }
      const started = Date.now();
      const timer = setInterval(async () => {
        if (popup.closed || Date.now() - started > 300000) {
          clearInterval(timer);
          return;
        }
        try {
          const res = await fetch('/auth/status', { headers: { Accept: 'application/json' }, cache: 'no-store' });
          if (res.ok && (await res.json()).authenticated) {
            clearInterval(timer);
            popup.close();
            window.location.href = '/';
          }
        } catch (e) {}
      }, 700);
    });
  }

  const pgText = document.getElementById('pg-text');
  const pgLang = document.getElementById('pg-language');
  const pgCheck = document.getElementById('pg-check');
  const pgStatus = document.getElementById('pg-status');
  const pgResults = document.getElementById('pg-results');
  let debugChecking = false;
  let debugLastChecked = null;
  let debugLastOk = false;
  let debugPollTimer = 0;
  let debugMatchesKey = '';
  let debugBlocked = false; // 4xx or too long: wait for a text or language change
  let debugExpired = false;
  let debugBackoff = 0;
  let debugRetryAt = 0;
  const maxBytes = pgText ? Number(pgText.dataset.maxBytes) || 0 : 0;

  document.querySelectorAll('.sample-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      if (pgText) {
        pgText.value = btn.dataset.sample || '';
        pgText.dispatchEvent(new Event('input', { bubbles: true }));
      }
    });
  });

  function showStatus(text, isError) {
    if (!pgStatus) return;
    pgStatus.textContent = text;
    pgStatus.classList.toggle('error', isError);
  }

  function showExpired() {
    debugExpired = true;
    showStatus('Session expired. ', true);
    if (!pgStatus) return;
    const a = document.createElement('a');
    a.href = '/';
    a.textContent = 'Sign in to keep checking';
    pgStatus.appendChild(a);
  }

  // Returns the delay in seconds.
  function scheduleRetry(retryAfter) {
    debugBackoff = Math.min(60000, debugBackoff ? debugBackoff * 2 : 2500);
    const ms = Math.max(debugBackoff, (Number(retryAfter) || 0) * 1000);
    debugRetryAt = Date.now() + ms;
    return Math.ceil(ms / 1000);
  }

  function renderMatches(data) {
    if (!pgResults) return;
    pgResults.replaceChildren();
    if (!data.matches || data.matches.length === 0) {
      const empty = document.createElement('p');
      empty.className = 'muted';
      empty.textContent = 'No issues found.';
      pgResults.appendChild(empty);
      return;
    }
    data.matches.forEach((m) => {
      const card = document.createElement('div');
      card.className = 'match';
      const msg = document.createElement('div');
      msg.className = 'match-message';
      msg.textContent = m.message || '(no message)';
      const meta = document.createElement('div');
      meta.className = 'match-meta';
      meta.textContent = (m.rule_id || '?') + ', offset ' + m.offset + ', length ' + m.length;
      card.appendChild(msg);
      card.appendChild(meta);
      if (m.suggestions && m.suggestions.length > 0) {
        const sug = document.createElement('div');
        sug.className = 'match-suggestions';
        const label = document.createElement('span');
        label.className = 'muted suggestions-label';
        label.textContent = 'Suggestions:';
        sug.appendChild(label);
        m.suggestions.slice(0, 12).forEach((s) => {
          const chip = document.createElement('span');
          chip.textContent = s === '' ? 'Remove' : s;
          sug.appendChild(chip);
        });
        card.appendChild(sug);
      }
      pgResults.appendChild(card);
    });
  }

  async function runCheck() {
    if (!pgText || !pgLang || debugChecking) return;
    const text = pgText.value;
    const language = pgLang.value;
    if (!text.trim()) {
      debugLastChecked = '';
      debugLastOk = true;
      showStatus('', false);
      if (pgResults) pgResults.replaceChildren();
      debugMatchesKey = '';
      return;
    }
    const bytes = maxBytes ? new TextEncoder().encode(text).length : 0;
    if (bytes > maxBytes) {
      debugBlocked = true;
      showStatus('Too long to check: ' + bytes.toLocaleString('en-US') + ' of ' + maxBytes.toLocaleString('en-US') + ' bytes.', true);
      return;
    }
    debugChecking = true;
    if (pgCheck) pgCheck.disabled = true;
    try {
      const resp = await fetch('/dashboard/playground/check', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
        body: JSON.stringify({ language: language, text: text }),
        credentials: 'same-origin'
      });
      let data = null;
      try { data = await resp.json(); } catch (e) {}
      if (resp.status === 401 || resp.status === 403 || resp.redirected || (!data && resp.status < 429)) {
        showExpired();
        return;
      }
      if (resp.status === 429 || resp.status >= 500 || !data) {
        debugLastOk = false;
        const secs = scheduleRetry(resp.headers.get('Retry-After'));
        showStatus('Request failed: ' + (data && data.error ? data.error : 'HTTP ' + resp.status) + '. Retrying in ' + secs + ' s.', true);
        return;
      }
      if (!resp.ok) {
        debugLastOk = false;
        if (pgText.value === text && pgLang.value === language) debugBlocked = true;
        showStatus('Request failed: ' + (data.error || 'HTTP ' + resp.status), true);
        return;
      }
      debugExpired = false;
      debugBackoff = 0;
      debugRetryAt = 0;
      if (pgText.value !== text || pgLang.value !== language) {
        debugLastOk = false;
        return;
      }
      const elapsed = typeof data.elapsed_ms === 'number' ? data.elapsed_ms.toFixed(1) : '?';
      debugLastChecked = text;
      debugLastOk = true;
      const key = JSON.stringify(data.matches || []);
      if (key !== debugMatchesKey) {
        debugMatchesKey = key;
        renderMatches(data);
      }
      const found = data.matches ? data.matches.length : 0;
      showStatus('HTTP ' + data.status + ' in ' + elapsed + ' ms, ' + (data.language || 'unknown language') + ', ' + found + (found === 1 ? ' issue' : ' issues'), false);
    } catch (e) {
      debugLastOk = false;
      showStatus("Can't reach the gateway. Retrying in " + scheduleRetry() + ' s.', true);
    } finally {
      debugChecking = false;
      if (pgCheck) pgCheck.disabled = false;
    }
  }

  document.querySelectorAll('form[data-confirm]').forEach((form) => {
    form.addEventListener('submit', (e) => {
      if (!window.confirm(form.dataset.confirm || 'Are you sure?')) e.preventDefault();
    });
  });

  if (pgCheck) pgCheck.addEventListener('click', runCheck);
  if (pgText) {
    pgText.addEventListener('keydown', (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') { e.preventDefault(); runCheck(); }
    });
    pgText.addEventListener('input', () => {
      debugLastChecked = null;
      debugLastOk = false;
      debugBlocked = false;
      if (!pgText.value.trim()) {
        if (pgResults) pgResults.replaceChildren();
        showStatus('', false);
        debugMatchesKey = '';
      }
    });
  }
  if (pgLang) {
    pgLang.addEventListener('change', () => {
      debugLastChecked = null;
      debugLastOk = false;
      debugBlocked = false;
    });
  }

  function chartEl(name, attrs) {
    const el = document.createElementNS('http://www.w3.org/2000/svg', name);
    Object.entries(attrs).forEach(([k, v]) => el.setAttribute(k, String(v)));
    return el;
  }

  function renderCharts() {
    document.querySelectorAll('.stats-chart').forEach((host) => {
      let data = {};
      try { data = JSON.parse(host.dataset.stats || '{}'); } catch (e) { data = {}; }
      const days = Array.isArray(data.days) ? data.days : [];
      host.replaceChildren();
      if (!days.some(d => d.words || d.errors)) {
        const empty = document.createElement('p');
        empty.className = 'chart-empty';
        empty.textContent = 'No checks recorded yet.';
        host.appendChild(empty);
        return;
      }
      // Two rows of bars sharing the days: each has its own scale, so neither
      // can be read against the other's axis.
      const W = 720, left = 44, rowH = 84, gap = 34, top = 20;
      const H = top + 2 * rowH + gap + 22;
      const svg = chartEl('svg', { viewBox: '0 0 ' + W + ' ' + H, role: 'img', class: 'chart-svg', 'aria-label': 'Words and mistakes per day, last ' + days.length + ' days' });
      const text = (x, y, anchor, value) => {
        svg.appendChild(chartEl('text', { x, y, 'text-anchor': anchor, class: 'chart-label' })).textContent = value;
      };
      const step = (W - left) / days.length;
      [['words', 'Words per day', 'chart-bar'], ['errors', 'Mistakes per day', 'chart-bar chart-errors']].forEach(([key, title, cls], row) => {
        const base = top + row * (rowH + gap) + rowH;
        const max = Math.max(1, ...days.map(d => d[key] || 0));
        text(left, base - rowH - 7, 'start', title);
        [[base, 0], [base - rowH, max]].forEach(([y, value]) => {
          svg.appendChild(chartEl('line', { x1: left, y1: y, x2: W, y2: y, class: 'chart-grid' }));
          text(left - 7, y + 4, 'end', value.toLocaleString('en-US'));
        });
        days.forEach((d, i) => {
          const h = ((d[key] || 0) / max) * rowH;
          if (h) svg.appendChild(chartEl('rect', { x: left + step * (i + 0.15), y: base - h, width: step * 0.7, height: h, class: cls }));
        });
      });
      days.forEach((d, i) => {
        const hit = chartEl('rect', { x: left + step * i, y: top, width: step, height: 2 * rowH + gap, class: 'chart-hit' });
        hit.appendChild(chartEl('title', {})).textContent = d.date + ': ' + (d.words || 0) + ' words, ' + (d.errors || 0) + ' mistakes';
        svg.appendChild(hit);
      });
      const middle = Math.floor((days.length - 1) / 2);
      [[0, 'start', left], [middle, 'middle', left + step * (middle + 0.5)], [days.length - 1, 'end', W]].forEach(([i, anchor, x]) => text(x, H - 4, anchor, String(days[i].date || '').slice(5)));
      host.appendChild(svg);
    });
  }

  function setupDebugPolling() {
    const input = document.getElementById('debug-poll-interval');
    const save = document.getElementById('save-debug-poll');
    const status = document.getElementById('debug-poll-status');
    if (!input || !save) return;
    const KEY = 'ltDebugPollMs';
    const adminMeta = document.querySelector('meta[name="user-admin"]');
    const isAdmin = !!(adminMeta && adminMeta.content === '1');
    const minMs = isAdmin ? -1 : 200;
    const clamp = (n) => Math.min(10000, Math.max(minMs, Math.round(n)));
    const load = () => {
      let n = 1000;
      try {
        const raw = window.localStorage.getItem(KEY);
        if (raw !== null) {
          const parsed = Number(raw);
          if (Number.isFinite(parsed) && parsed >= minMs) n = parsed;
        }
      } catch (e) {}
      return clamp(n);
    };
    const fmt = (v) => v < 0 ? 'disabled' : v + ' ms';
    input.value = String(load());
    const saveValue = () => {
      const rawStr = input.value.trim();
      const raw = rawStr === '' ? 1000 : Number(rawStr);
      const val = clamp(Number.isFinite(raw) ? raw : 1000);
      input.value = String(val);
      try { window.localStorage.setItem(KEY, String(val)); } catch (e) {}
      if (status) status.textContent = 'Saved: ' + fmt(val);
    };
    save.addEventListener('click', saveValue);
    input.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') { e.preventDefault(); saveValue(); }
    });
    if (status) status.textContent = 'Current: ' + fmt(load());

    const getPollMs = () => {
      let n = load();
      if (isAdmin && n < 0) return -1;
      return clamp(n);
    };
    const pollLoop = () => {
      clearTimeout(debugPollTimer);
      const ms = getPollMs();
      if (ms < 0) {
        debugPollTimer = setTimeout(pollLoop, 1000);
        return;
      }
      if (!pgText || !pgLang) {
        debugPollTimer = setTimeout(pollLoop, ms === 0 ? 50 : Math.min(ms, 1000));
        return;
      }
      const due = !debugExpired && !debugBlocked && Date.now() >= debugRetryAt &&
        pgText.value.trim() && (!debugLastOk || pgText.value !== debugLastChecked);
      if (due) {
        runCheck().finally(() => {
          debugPollTimer = setTimeout(pollLoop, ms === 0 ? 0 : ms);
        });
      } else {
        debugPollTimer = setTimeout(pollLoop, ms === 0 ? 50 : ms);
      }
    };
    debugPollTimer = setTimeout(pollLoop, 150);
  }
  // The editor keeps unsaved text in this tab. Signing out from any page drops it.
  document.querySelectorAll('form[action="/logout"]').forEach((form) => form.addEventListener('submit', () => {
    try {
      Object.keys(window.sessionStorage).filter(k => k.startsWith('plDraft:')).forEach(k => window.sessionStorage.removeItem(k));
    } catch (e) {}
  }));
  setupDebugPolling();
  renderCharts();
})();
