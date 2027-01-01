(function () {
  'use strict';
  const csrfMeta = document.querySelector('meta[name="csrf-token"]');
  const csrf = csrfMeta ? csrfMeta.content : '';

  function copyFrom(button, inputId) {
    const input = document.getElementById(inputId);
    if (!input) return;
    const value = input.value;
    const done = () => {
      const old = button.textContent;
      button.textContent = 'Copied';
      setTimeout(() => { button.textContent = old; }, 1500);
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

  function renderMatches(data) {
    if (!pgResults) return;
    pgResults.replaceChildren();
    if (!data.matches || data.matches.length === 0) {
      const empty = document.createElement('p');
      empty.className = 'muted';
      empty.textContent = 'No matches — no issues found.';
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
      meta.textContent = 'rule=' + (m.rule_id || '?') + ' · offset=' + m.offset + ' · length=' + m.length;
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
          chip.textContent = s;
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
      if (!resp.ok) {
        debugLastOk = false;
        const detail = data && data.error ? data.error : ('HTTP ' + resp.status);
        showStatus('Request failed: ' + detail, true);
        return;
      }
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
      showStatus('HTTP ' + data.status + ' · ' + elapsed + ' ms · language ' + (data.language || '?') + ' · ' + (data.matches ? data.matches.length : 0) + ' match(es)', false);
    } catch (e) {
      debugLastOk = false;
      showStatus('Request failed: network or gateway error.', true);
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
      const W = 720, H = 190, left = 34, right = 10, top = 12, bottom = 34;
      const plotW = W - left - right, plotH = H - top - bottom;
      const maxWords = Math.max(1, ...days.map(d => d.words || 0));
      const maxErrors = Math.max(1, ...days.map(d => d.errors || 0));
      const svg = chartEl('svg', { viewBox: '0 0 ' + W + ' ' + H, role: 'img', 'aria-label': 'Daily words and mistakes chart' });
      svg.setAttribute('class', 'chart-svg');
      // horizontal grid + word scale labels
      for (let i = 0; i <= 3; i++) {
        const y = top + (plotH * i) / 3;
        svg.appendChild(chartEl('line', { x1: left, y1: y, x2: W - right, y2: y, stroke: '#3a2c35', 'stroke-width': 1 }));
        const label = chartEl('text', { x: left - 5, y: y + 3, 'text-anchor': 'end', fill: '#a88b96', 'font-size': 9 });
        label.textContent = String(Math.round(maxWords * (1 - i / 3)));
        svg.appendChild(label);
      }
      const n = Math.max(1, days.length);
      const step = plotW / n;
      const barW = Math.max(2, step * 0.58);
      const errorPoints = [];
      days.forEach((d, i) => {
        const cx = left + step * (i + 0.5);
        const words = d.words || 0;
        const errors = d.errors || 0;
        const h = (words / maxWords) * plotH;
        const bar = chartEl('rect', {
          x: cx - barW / 2, y: top + plotH - h, width: barW, height: Math.max(0, h),
          rx: 1.5, fill: '#f3a3b8', opacity: words > 0 ? 0.86 : 0.18
        });
        svg.appendChild(chartEl('title', {})).textContent = d.date + ': ' + words + ' words, ' + errors + ' mistakes';
        const titleNode = svg.lastChild;
        bar.appendChild(titleNode);
        svg.appendChild(bar);
        const ey = top + plotH - (errors / maxErrors) * plotH;
        errorPoints.push([cx, ey]);
        if (errors > 0) {
          svg.appendChild(chartEl('circle', { cx, cy: ey, r: 2.2, fill: '#eb6f92' }));
        }
        if (i === 0 || i === n - 1 || i === Math.floor((n - 1) / 2)) {
          const lab = chartEl('text', { x: cx, y: H - 12, 'text-anchor': 'middle', fill: '#a88b96', 'font-size': 9 });
          lab.textContent = String(d.date || '').slice(5);
          svg.appendChild(lab);
        }
      });
      if (errorPoints.length > 1) {
        const path = errorPoints.map((p, i) => (i === 0 ? 'M' : 'L') + p[0].toFixed(1) + ' ' + p[1].toFixed(1)).join(' ');
        svg.appendChild(chartEl('path', { d: path, fill: 'none', stroke: '#eb6f92', 'stroke-width': 1.5, 'stroke-linejoin': 'round' }));
      }
      host.appendChild(svg);
      if (!data.totalWords && !data.totalErrors && !data.totalChecks) {
        const empty = document.createElement('p');
        empty.className = 'chart-empty muted';
        empty.textContent = 'No checks recorded yet. Stats appear after you check text.';
        host.appendChild(empty);
      }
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
      const due = pgText.value.trim() && (!debugLastOk || pgText.value !== debugLastChecked);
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
  setupDebugPolling();
  renderCharts();
})();
