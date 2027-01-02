(function () {
  'use strict';
  const tr = (s) => (window.t ? window.t(s) : s);
  const csrfMeta = document.querySelector('meta[name="csrf-token"]');
  const csrf = csrfMeta ? csrfMeta.content : '';

  function copyFrom(button, inputId) {
    const input = document.getElementById(inputId);
    if (!input) return;
    const value = input.value;
    const done = () => {
      const old = button.textContent;
      button.textContent = tr('Copied');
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
      btn.setAttribute('aria-label', tr('Show password'));
      btn.setAttribute('aria-pressed', 'false');
      wrap.appendChild(btn);
    }
    if (btn.dataset.toggleBound === '1') return;
    btn.dataset.toggleBound = '1';
    btn.addEventListener('click', () => {
      const show = input.type === 'password';
      input.type = show ? 'text' : 'password';
      btn.setAttribute('aria-label', tr(show ? 'Hide password' : 'Show password'));
      btn.setAttribute('aria-pressed', show ? 'true' : 'false');
    });
  });

  const googleBtn = document.querySelector('.google-btn');
  if (googleBtn) {
    googleBtn.addEventListener('click', (event) => {
      event.preventDefault();
      const oldAlert = document.querySelector('.oauth-alert');
      if (oldAlert) oldAlert.remove();
      const width = 480;
      const height = 640;
      const left = window.screenX + Math.max(0, (window.outerWidth - width) / 2);
      const top = window.screenY + Math.max(0, (window.outerHeight - height) / 2);
      const popup = window.open(googleBtn.href + '?popup=1', 'perfectlingua-google', `popup=yes,width=${width},height=${height},left=${left},top=${top}`);
      if (!popup) window.location.href = googleBtn.href;
    });
  }

  function showLoginError(message) {
    const card = document.querySelector('.login-card');
    if (!card) {
      window.location.reload();
      return;
    }
    let alert = card.querySelector('.oauth-alert');
    if (!alert) {
      alert = document.createElement('div');
      alert.className = 'alert error oauth-alert';
      alert.setAttribute('role', 'alert');
      card.insertBefore(alert, card.querySelector('form') || card.firstChild);
    }
    alert.textContent = window.t ? window.t(message) : message;
  }

  window.addEventListener('message', (event) => {
    if (event.origin !== window.location.origin) return;
    const data = event.data || {};
    if (data.type !== 'perfectlingua-oauth') return;
    if (data.ok) {
      window.location.href = data.target === '/auth/complete' ? '/auth/complete' : '/';
      return;
    }
    showLoginError(data.error || 'Google sign-in failed. Please try again.');
  });

  document.querySelectorAll('.lang-link').forEach((link) => {
    link.addEventListener('click', (event) => {
      const lang = link.dataset.lang;
      if (!lang) return;
      event.preventDefault();
      const next = window.location.pathname + window.location.search;
      window.location.href = '/lang/' + encodeURIComponent(lang) + '?next=' + encodeURIComponent(next);
    });
  });
  const currentLang = document.documentElement.lang || 'en';
  document.addEventListener('click', (event) => {
    document.querySelectorAll('.lang-menu[open]').forEach((menu) => {
      if (!menu.contains(event.target)) menu.removeAttribute('open');
    });
  });
  document.querySelectorAll('.lang-link').forEach((link) => {
    if (link.dataset.lang === currentLang) link.classList.add('active');
  });

  (function setupNavUnderline() {
    const nav = document.querySelector('.topnav');
    if (!nav) return;
    let underline = nav.querySelector('.nav-underline');
    if (!underline) {
      underline = document.createElement('span');
      underline.className = 'nav-underline';
      underline.setAttribute('aria-hidden', 'true');
      nav.appendChild(underline);
    }
    const links = Array.from(nav.querySelectorAll('a'));
    const activeLink = nav.querySelector('a.active');
    let hovered = null;
    let focused = null;
    let lastInput = null;
    let current = activeLink;
    const preferred = () => {
      if (lastInput === 'pointer' && hovered) return hovered;
      if (lastInput === 'keyboard' && focused) return focused;
      return focused || hovered || current;
    };
    function moveTo(link) {
      if (!link) {
        underline.style.opacity = '0';
        return;
      }
      const navRect = nav.getBoundingClientRect();
      const r = link.getBoundingClientRect();
      underline.style.width = r.width + 'px';
      underline.style.transform = 'translateX(' + (r.left - navRect.left) + 'px)';
      underline.style.opacity = '1';
    }
    if (current) moveTo(current);
    nav.addEventListener('mousemove', (e) => {
      const link = e.target.closest('a');
      const target = link && nav.contains(link) ? link : null;
      if (target === hovered && (target === null || lastInput === 'pointer')) return;
      hovered = target;
      if (target) lastInput = 'pointer';
      moveTo(preferred());
    });
    nav.addEventListener('mouseleave', () => {
      if (!hovered) return;
      hovered = null;
      moveTo(preferred());
    });
    links.forEach((link) => {
      link.addEventListener('focus', () => {
        focused = link;
        lastInput = 'keyboard';
        moveTo(preferred());
      });
      link.addEventListener('blur', () => {
        if (focused !== link) return;
        focused = null;
        moveTo(preferred());
      });
    });
    window.addEventListener('resize', () => moveTo(preferred()));
    window.addEventListener('load', () => moveTo(preferred()));
    if (document.fonts && document.fonts.ready) document.fonts.ready.then(() => moveTo(preferred()));
  })();

  const pgText = document.getElementById('pg-text');
  const pgLang = document.getElementById('pg-language');
  const pgCompare = document.getElementById('pg-compare');
  const pgCheck = document.getElementById('pg-check');
  const pgStatus = document.getElementById('pg-status');
  const pgResults = document.getElementById('pg-results');
  let debugChecking = false;
  let debugLastChecked = null;
  let debugLastOk = false;
  let debugPollTimer = 0;
  let debugMatchesKey = '';
  let debugLastPayload = null;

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

  function renderMatches(data, target) {
    const host = target || pgResults;
    if (!host) return;
    host.replaceChildren();
    if (!data.matches || data.matches.length === 0) {
      const empty = document.createElement('div');
      empty.className = 'empty-state';
      const strong = document.createElement('strong');
      strong.textContent = tr('No errors found!');
      const span = document.createElement('span');
      span.textContent = tr('The text is clean.');
      empty.appendChild(strong);
      empty.appendChild(span);
      host.appendChild(empty);
      return;
    }
    data.matches.forEach((m) => {
      const card = document.createElement('div');
      card.className = 'match';
      const msg = document.createElement('div');
      msg.className = 'match-message';
      msg.textContent = m.message || tr('(no message)');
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
        label.textContent = tr('Suggestions:');
        sug.appendChild(label);
        m.suggestions.slice(0, 12).forEach((s) => {
          const chip = document.createElement('span');
          chip.textContent = s;
          sug.appendChild(chip);
        });
        card.appendChild(sug);
      }
      host.appendChild(card);
    });
  }

  function renderDebugResults(data, compareRequested) {
    if (!pgResults) return;
    if (!compareRequested) {
      renderMatches(data, pgResults);
      return;
    }
    pgResults.replaceChildren();
    const grid = document.createElement('div');
    grid.className = 'compare-grid';
    const left = document.createElement('section');
    left.className = 'compare-col'; // primary
    const leftHead = document.createElement('h3');
    leftHead.textContent = 'PerfectLingua';
    const leftMeta = document.createElement('span');
    leftMeta.className = 'meta';
    leftMeta.textContent = (data.matches ? data.matches.length : 0) + ' ' + tr((data.matches && data.matches.length === 1) ? 'match' : 'matches');
    leftHead.appendChild(document.createTextNode(' '));
    leftHead.appendChild(leftMeta);
    left.appendChild(leftHead);
    const leftList = document.createElement('div');
    leftList.className = 'compare-list';
    renderMatches(data, leftList);
    left.appendChild(leftList);
    grid.appendChild(left);

    const right = document.createElement('section');
    right.className = 'compare-col';
    const rightHead = document.createElement('h3');
    rightHead.textContent = 'LanguageTool 6.8';
    const cmp = data.compare;
    const rightMeta = document.createElement('span');
    rightMeta.className = 'meta';
    rightHead.appendChild(document.createTextNode(' '));
    rightHead.appendChild(rightMeta);
    right.appendChild(rightHead);
    const rightList = document.createElement('div');
    rightList.className = 'compare-list';
    if (!cmp) {
      rightMeta.textContent = tr('not configured');
      const p = document.createElement('p'); p.className = 'muted'; p.textContent = tr('comparison engine is not configured');
      rightList.appendChild(p);
    } else if (cmp.error) {
      rightMeta.textContent = 'error';
      const p = document.createElement('p'); p.className = 'muted'; p.textContent = cmp.error;
      rightList.appendChild(p);
    } else {
      const count = Array.isArray(cmp.matches) ? cmp.matches.length : 0;
      const cmpElapsed = typeof cmp.elapsed_ms === 'number' ? cmp.elapsed_ms.toFixed(1) + ' ms' : '';
      rightMeta.textContent = count + ' ' + tr(count === 1 ? 'match' : 'matches') + (cmpElapsed ? ' · ' + cmpElapsed : '');
      renderMatches({ matches: cmp.matches || [] }, rightList);
    }
    right.appendChild(rightList);
    grid.appendChild(right);
    pgResults.appendChild(grid);

    const primaryIds = new Set((data.matches || []).map((m) => m.rule_id || '?'));
    const cmpList = cmp && Array.isArray(cmp.matches) ? cmp.matches : [];
    const cmpIds = new Set(cmpList.map((m) => m.rule_id || '?'));
    const onlyPrimary = [...primaryIds].filter((id) => !cmpIds.has(id));
    const onlyCmp = [...cmpIds].filter((id) => !primaryIds.has(id));
    const both = [...primaryIds].filter((id) => cmpIds.has(id));
    const diffSummary = document.createElement('div');
    diffSummary.className = 'diff-summary';
    const addDiffRow = (label, ids) => {
      const row = document.createElement('div');
      row.textContent = label + ' ' + (ids.length ? ids.join(', ') : '—') + ' (' + ids.length + ')';
      diffSummary.appendChild(row);
    };
    addDiffRow(tr('Only PerfectLingua:'), onlyPrimary);
    addDiffRow(tr('Only LanguageTool:'), onlyCmp);
    addDiffRow(tr('Both:'), both);
    pgResults.appendChild(diffSummary);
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
      debugLastPayload = null;
      return;
    }
    const compare = !!(pgCompare && pgCompare.checked);
    debugChecking = true;
    if (pgCheck) pgCheck.disabled = true;
    try {
      const resp = await fetch('/dashboard/playground/check', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
        body: JSON.stringify({ language: language, text: text, source: 'debug', compare: compare }),
        credentials: 'same-origin'
      });
      let data = null;
      try { data = await resp.json(); } catch (e) {}
      if (!resp.ok) {
        debugLastOk = false;
        const detail = data && data.error ? data.error : ('HTTP ' + resp.status);
        showStatus(tr('Request failed:') + ' ' + detail, true);
        return;
      }
      if (pgText.value !== text || pgLang.value !== language) {
        debugLastOk = false;
        return;
      }
      const elapsed = typeof data.elapsed_ms === 'number' ? data.elapsed_ms.toFixed(1) : '?';
      debugLastChecked = text;
      debugLastOk = true;
      const cmp = compare ? data.compare : null;
      debugLastPayload = {
        language: data.language || language,
        text: text,
        perfectlingua: {
          status: data.status,
          elapsed_ms: data.elapsed_ms,
          language: data.language,
          matches: data.matches || []
        },
        compare: compare ? (data.compare || null) : null
      };
      const key = JSON.stringify([data.matches || [], cmp]);
      if (key !== debugMatchesKey) {
        debugMatchesKey = key;
        renderDebugResults(data, compare);
      }
      let statusText = 'PerfectLingua: HTTP ' + data.status + ' · ' + elapsed + ' ms · ' + tr('language') + ' ' + (data.language || '?') + ' · ' + (data.matches ? data.matches.length : 0) + ' ' + tr('matches');
      if (compare) {
        if (cmp && !cmp.error) statusText += ' · LanguageTool 6.8: HTTP ' + cmp.status + ' · ' + (typeof cmp.elapsed_ms === 'number' ? cmp.elapsed_ms.toFixed(1) : '?') + ' ms · ' + (cmp.matches ? cmp.matches.length : 0) + ' ' + tr('matches');
        else statusText += ' · LanguageTool 6.8: ' + (cmp && cmp.error ? cmp.error : tr('not configured'));
      }
      showStatus(statusText, false);
    } catch (e) {
      debugLastOk = false;
      showStatus(tr('Request failed: network or gateway error.'), true);
    } finally {
      debugChecking = false;
      if (pgCheck) pgCheck.disabled = false;
    }
  }

  document.querySelectorAll('form[data-confirm]').forEach((form) => {
    form.addEventListener('submit', (e) => {
      if (!window.confirm(form.dataset.confirm || tr('Are you sure?'))) e.preventDefault();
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
  if (pgCompare) {
    pgCompare.addEventListener('change', () => {
      debugLastChecked = null;
      debugLastOk = false;
      runCheck();
    });
  }

  const pgCopyJson = document.getElementById('pg-copy-json');
  const pgReportIssue = document.getElementById('pg-report-issue');

  function flashCopied(button) {
    const old = button.textContent;
    button.textContent = tr('Copied');
    setTimeout(() => { button.textContent = old; }, 1500);
  }

  function copyDebugText(text, button) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(() => flashCopied(button)).catch(() => {
        fallbackCopy(text, button);
      });
      return;
    }
    fallbackCopy(text, button);
  }

  function fallbackCopy(text, button) {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    try { document.execCommand('copy'); flashCopied(button); } catch (e) {}
    ta.remove();
  }

  if (pgCopyJson) {
    pgCopyJson.addEventListener('click', () => {
      if (!debugLastPayload) return;
      copyDebugText(JSON.stringify(debugLastPayload, null, 2), pgCopyJson);
    });
  }

  if (pgReportIssue) {
    pgReportIssue.addEventListener('click', () => {
      if (!debugLastPayload) return;
      const p = debugLastPayload;
      const lines = [];
      lines.push('**Language:** ' + (p.language || '?'));
      lines.push('');
      lines.push('**Text:**');
      lines.push(p.text.slice(0, 1500));
      lines.push('');
      const pl = p.perfectlingua || {};
      const plMatches = Array.isArray(pl.matches) ? pl.matches : [];
      lines.push('**PerfectLingua** (' + plMatches.length + ' matches):');
      plMatches.forEach((m) => lines.push('- [' + (m.rule_id || '?') + '] ' + (m.message || '')));
      if (p.compare) {
        lines.push('');
        if (p.compare.error) {
          lines.push('**LanguageTool 6.8:** error: ' + p.compare.error);
        } else {
          const cm = Array.isArray(p.compare.matches) ? p.compare.matches : [];
          lines.push('**LanguageTool 6.8** (' + cm.length + ' matches):');
          cm.forEach((m) => lines.push('- [' + (m.rule_id || '?') + '] ' + (m.message || '')));
        }
      }
      const title = 'Proofreading issue: ' + p.text.slice(0, 60);
      const url = 'https://github.com/AuchenDevs/PerfectLingua-Gateway/issues/new?title=' + encodeURIComponent(title) + '&body=' + encodeURIComponent(lines.join('\n'));
      window.open(url, '_blank', 'noopener');
    });
  }

  function chartEl(name, attrs) {
    const el = document.createElementNS('http://www.w3.org/2000/svg', name);
    Object.entries(attrs).forEach(([k, v]) => el.setAttribute(k, String(v)));
    return el;
  }

  function humanizeRule(rule) {
    const text = String(rule || '').toLowerCase().replace(/_/g, ' ').trim();
    return text ? text.charAt(0).toUpperCase() + text.slice(1) : String(rule || '');
  }

  function renderBarChart(host, days, key, color) {
    const tr = (s) => (window.t ? window.t(s) : s);
    const isWords = key === 'words';
    const total = days.reduce((sum, d) => sum + (Number(d[key]) || 0), 0);
    host.replaceChildren();
    if (total === 0) {
      const empty = document.createElement('p');
      empty.className = 'chart-empty muted';
      empty.textContent = tr(isWords ? 'No activity yet. Stats appear after you check some text.' : 'No mistakes found in this period.');
      host.appendChild(empty);
      return;
    }
    const W = 560, H = 180, left = 34, right = 12, top = 14, bottom = 28;
    const plotW = W - left - right, plotH = H - top - bottom;
    const max = Math.max(1, ...days.map((d) => Number(d[key]) || 0));
    const n = Math.max(1, days.length);
    const step = plotW / Math.max(1, n - 1);
    const xAt = (i) => left + (n === 1 ? plotW / 2 : step * i);
    const yAt = (v) => top + plotH - ((Number(v) || 0) / max) * plotH;
    const svg = chartEl('svg', { viewBox: '0 0 ' + W + ' ' + H, role: 'img', 'aria-label': tr(isWords ? 'Words checked per day' : 'Mistakes found per day') });
    svg.setAttribute('class', 'chart-svg');
    for (let i = 0; i <= 2; i++) {
      const y = top + (plotH * i) / 2;
      svg.appendChild(chartEl('line', { x1: left, y1: y, x2: W - right, y2: y, stroke: '#3a2c35', 'stroke-width': 1 }));
      const label = chartEl('text', { x: left - 5, y: y + 3, 'text-anchor': 'end', fill: '#a88b96', 'font-size': 9 });
      label.textContent = String(Math.round(max * (1 - i / 2)));
      svg.appendChild(label);
    }
    const points = days.map((d, i) => [xAt(i), yAt(d[key])]);
    if (points.length > 0) {
      const line = points.map((p, i) => (i === 0 ? 'M' : 'L') + p[0].toFixed(1) + ' ' + p[1].toFixed(1)).join(' ');
      const area = line + ' L' + points[points.length - 1][0].toFixed(1) + ' ' + (top + plotH).toFixed(1) + ' L' + points[0][0].toFixed(1) + ' ' + (top + plotH).toFixed(1) + ' Z';
      svg.appendChild(chartEl('path', { d: area, fill: color, opacity: 0.12 }));
      svg.appendChild(chartEl('path', { d: line, fill: 'none', stroke: color, 'stroke-width': 2, 'stroke-linejoin': 'round', 'stroke-linecap': 'round' }));
    }
    days.forEach((d, i) => {
      const value = Number(d[key]) || 0;
      const x = xAt(i), y = yAt(value);
      if (value > 0) {
        svg.appendChild(chartEl('circle', { cx: x, cy: y, r: 2.3, fill: color, stroke: '#2b2128', 'stroke-width': 1 }));
      }
      const hit = chartEl('circle', { cx: x, cy: y, r: 5, fill: 'transparent' });
      const titleNode = chartEl('title', {});
      titleNode.textContent = d.date + ': ' + value + ' ' + tr(isWords ? 'words' : 'mistakes');
      hit.appendChild(titleNode);
      svg.appendChild(hit);
      if (i === 0 || i === n - 1 || i === Math.floor((n - 1) / 2)) {
        const lab = chartEl('text', { x, y: H - 10, 'text-anchor': 'middle', fill: '#a88b96', 'font-size': 9 });
        lab.textContent = String(d.date || '').slice(5);
        svg.appendChild(lab);
      }
    });
    host.appendChild(svg);
  }

  function renderCharts() {
    document.querySelectorAll('.stats-chart').forEach((host) => {
      let data = {};
      try { data = JSON.parse(host.dataset.stats || '{}'); } catch (e) { data = {}; }
      const days = Array.isArray(data.days) ? data.days : [];
      const key = host.dataset.chart === 'errors' ? 'errors' : 'words';
      renderBarChart(host, days, key, key === 'errors' ? '#eb6f92' : '#f3a3b8');
    });
    document.querySelectorAll('.rule-label[data-rule]').forEach((el) => {
      const rule = el.dataset.rule || '';
      el.title = rule;
      el.textContent = humanizeRule(rule);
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
    const fmt = (v) => v < 0 ? (window.t ? window.t('disabled') : 'disabled') : v + ' ms';
    input.value = String(load());
    const saveValue = () => {
      const rawStr = input.value.trim();
      const raw = rawStr === '' ? 1000 : Number(rawStr);
      const val = clamp(Number.isFinite(raw) ? raw : 1000);
      input.value = String(val);
      try { window.localStorage.setItem(KEY, String(val)); } catch (e) {}
      if (status) status.textContent = (window.t ? window.t('Saved:') : 'Saved:') + ' ' + fmt(val);
    };
    save.addEventListener('click', saveValue);
    input.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') { e.preventDefault(); saveValue(); }
    });
    if (status) status.textContent = (window.t ? window.t('Current:') : 'Current:') + ' ' + fmt(load());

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
