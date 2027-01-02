(function () {
  'use strict';
  const tr = (s) => (window.t ? window.t(s) : s);
  const ta = document.getElementById('editor-text');
  const preview = document.getElementById('editor-preview');
  const wordCount = document.getElementById('editor-word-count');
  const charCount = document.getElementById('editor-char-count');
  const langSel = document.getElementById('editor-language');
  const autoOption = document.getElementById('editor-auto-option');
  const detectedEl = document.getElementById('editor-detected');
  const statusEl = document.getElementById('editor-status');
  const resultsEl = document.getElementById('editor-results');
  const csrfMeta = document.querySelector('meta[name="csrf-token"]');
  const csrf = csrfMeta ? csrfMeta.content : '';
  if (!ta || !preview) return;

  const highlights = document.getElementById('editor-highlights');
  const highlightsInner = document.getElementById('editor-highlights-inner');
  const popover = document.getElementById('suggestion-popover');
  const popSev = document.getElementById('popover-severity');
  const popTitle = document.getElementById('popover-title');
  const popMsg = document.getElementById('popover-message');
  const popSug = document.getElementById('popover-suggestions');
  const popClose = document.getElementById('popover-close');
  let matches = [];
  let checking = false;
  let lastCheckedText = null;
  let lastCheckOk = false;
  let pollTimer = 0;
  let lastDetected = '';
  let lastHighlightedText = '';
  let renderedMatchKeys = [];
  let matchCardCache = new Map();
  const EDITOR_POLL_MS = 2500;

  const WORD_RE = /[\p{L}\p{N}]+(?:['’\-][\p{L}\p{N}]+)*/gu;

  function countWords(text) {
    const m = text.match(WORD_RE);
    return m ? m.length : 0;
  }

  function updateCounts() {
    const text = ta.value;
    if (wordCount) wordCount.textContent = countWords(text) + ' ' + tr(countWords(text) === 1 ? 'word' : 'words');
    if (charCount) charCount.textContent = text.length + ' ' + tr(text.length === 1 ? 'character' : 'characters');
  }

  function severityOf(m) {
    const it = String(m.issue_type || '').toLowerCase();
    const cat = String(m.category || '').toUpperCase();
    const rule = String(m.rule_id || '').toUpperCase();
    if (it.includes('misspell') || cat.includes('TYPO') || cat.includes('SPELL') || rule.includes('MORFOLOGIK') || rule.includes('SPELL')) return 'spelling';
    if (it.includes('style') || cat === 'STYLE' || cat.includes('STYLE')) return 'style';
    if (it.includes('typograph') || it.includes('punctuation') || cat.includes('PUNCT') || cat.includes('TYPOGRAPHY')) return 'punctuation';
    return 'grammar';
  }

  function syncHighlightScroll() {
    if (!highlightsInner) return;
    highlightsInner.style.width = ta.clientWidth + 'px';
    highlightsInner.style.transform = 'translate(' + (-ta.scrollLeft) + 'px,' + (-ta.scrollTop) + 'px)';
  }

  function renderHighlights() {
    if (!highlightsInner) return;
    highlightsInner.replaceChildren();
    const text = ta.value;
    const valid = [];
    matches.forEach((m, idx) => {
      if (!m || typeof m.offset !== 'number' || typeof m.length !== 'number') return;
      if (m.offset < 0 || m.length <= 0 || m.offset >= text.length) return;
      valid.push({ m, idx, start: m.offset, end: Math.min(text.length, m.offset + m.length) });
    });
    valid.sort((a, b) => a.start - b.start || b.end - a.end);
    let pos = 0;
    valid.forEach(({ m, idx, start, end }) => {
      if (end <= pos) return;
      if (start < pos) start = pos;
      if (start > pos) highlightsInner.appendChild(document.createTextNode(text.slice(pos, start)));
      const span = document.createElement('span');
      span.className = 'inline-mark sev-' + severityOf(m);
      span.dataset.idx = String(idx);
      span.textContent = text.slice(start, end);
      highlightsInner.appendChild(span);
      pos = end;
    });
    if (pos < text.length) highlightsInner.appendChild(document.createTextNode(text.slice(pos)));
    lastHighlightedText = text;
    syncHighlightScroll();
  }

  function closePopover() {
    if (popover) popover.hidden = true;
  }

  function showPopover(match, anchor) {
    if (!popover || !match) return;
    const sev = severityOf(match);
    popSev.textContent = tr(sev);
    popSev.className = 'sev-label sev-' + sev;
    if (popTitle) {
      popTitle.textContent = match.rule_description || '';
      popTitle.hidden = !match.rule_description;
    }
    popMsg.textContent = match.message || match.short_message || tr('(no message)');
    popSug.replaceChildren();
    const allSuggestions = Array.isArray(match.suggestions) ? match.suggestions : [];
    const suggestions = allSuggestions.slice(0, 12);
    popSug.className = allSuggestions.length >= 12 ? 'popover-suggestions is-max' : 'popover-suggestions';
    if (!suggestions.length) {
      const empty = document.createElement('span');
      empty.className = 'popover-empty';
      empty.textContent = tr('No suggestions.');
      popSug.appendChild(empty);
    } else {
      suggestions.forEach((s) => {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.textContent = s;
        btn.addEventListener('click', (e) => {
          e.stopPropagation();
          applySuggestion(match, s);
        });
        popSug.appendChild(btn);
      });
    }
    popover.hidden = false;
    const rect = anchor.getBoundingClientRect();
    const pr = popover.getBoundingClientRect();
    let left = Math.min(Math.max(8, rect.left), Math.max(8, window.innerWidth - pr.width - 8));
    let top = rect.bottom + 8;
    if (top + pr.height > window.innerHeight - 8) top = Math.max(8, rect.top - pr.height - 8);
    popover.style.left = left + 'px';
    popover.style.top = top + 'px';
  }

  function applySuggestion(match, replacement) {
    closePopover();
    const start = match.offset;
    const end = Math.min(ta.value.length, match.offset + match.length);
    replaceRange(start, end, replacement, start + replacement.length, start + replacement.length);
    ta.focus();
  }

  function updateDetectedDisplay() {
    const show = langSel && langSel.value === 'auto' && lastDetected;
    if (autoOption) autoOption.textContent = show ? tr('Auto-detect') + ' · ' + lastDetected : tr('Auto-detect');
    if (detectedEl) {
      detectedEl.hidden = !show;
      detectedEl.textContent = show ? tr('Detected:') + ' ' + lastDetected : '';
    }
  }

  function setupSplitter() {
    const grid = document.getElementById('editor-grid');
    const splitter = document.getElementById('editor-splitter');
    if (!grid || !splitter) return;
    const KEY = 'ltEditorSplitPct';
    let pct = 55;
    try {
      const raw = window.localStorage.getItem(KEY);
      if (raw !== null) {
        const n = Number(raw);
        if (Number.isFinite(n) && n > 0) pct = n;
      }
    } catch (e) {}
    const apply = () => {
      pct = Math.min(80, Math.max(25, pct));
      grid.style.setProperty('--editor-left', pct.toFixed(2) + '%');
    };
    const save = () => { try { window.localStorage.setItem(KEY, pct.toFixed(2)); } catch (e) {} };
    apply();
    splitter.addEventListener('pointerdown', (e) => {
      e.preventDefault();
      splitter.setPointerCapture(e.pointerId);
      document.body.classList.add('resizing');
      const move = (ev) => {
        const r = grid.getBoundingClientRect();
        if (!r.width) return;
        const usable = Math.max(1, r.width - 5);
        pct = Math.max(25, Math.min(80, ((ev.clientX - r.left) / usable) * 100));
        apply();
      };
      const up = () => {
        document.body.classList.remove('resizing');
        splitter.removeEventListener('pointermove', move);
        splitter.removeEventListener('pointerup', up);
        splitter.removeEventListener('pointercancel', up);
        save();
        syncHighlightScroll();
      };
      splitter.addEventListener('pointermove', move);
      splitter.addEventListener('pointerup', up);
      splitter.addEventListener('pointercancel', up);
    });
    splitter.addEventListener('keydown', (e) => {
      if (e.key === 'ArrowLeft') { e.preventDefault(); pct -= 2; apply(); save(); syncHighlightScroll(); }
      if (e.key === 'ArrowRight') { e.preventDefault(); pct += 2; apply(); save(); syncHighlightScroll(); }
    });
  }

  function replaceRange(start, end, text, selStart, selEnd) {
    ta.focus();
    ta.setSelectionRange(start, end);
    let inserted = false;
    try {
      inserted = document.execCommand('insertText', false, text);
    } catch (e) { inserted = false; }
    if (!inserted) {
      ta.setRangeText(text, start, end, 'end');
    }
    ta.setSelectionRange(selStart, selEnd);
    ta.dispatchEvent(new Event('input', { bubbles: true }));
  }

  function wrapSelection(before, after, placeholder) {
    const start = ta.selectionStart;
    const end = ta.selectionEnd;
    const selected = ta.value.slice(start, end) || placeholder;
    const text = before + selected + after;
    const selStart = start + before.length;
    replaceRange(start, end, text, selStart, selStart + selected.length);
  }

  function lineRange() {
    const v = ta.value;
    const s = ta.selectionStart;
    let e = ta.selectionEnd;
    const ls = v.lastIndexOf('\n', s - 1) + 1;
    if (e > s && e > ls && v[e - 1] === '\n') e -= 1;
    const next = v.indexOf('\n', e);
    const le = next === -1 ? v.length : next;
    return { ls, le, next, text: v.slice(ls, le), value: v };
  }

  function prefixLines(kind) {
    const r = lineRange();
    const lines = r.text.split('\n');
    let out;
    if (kind === 'heading') {
      out = lines.map(l => /^#{1,6}\s+/.test(l) ? l : '# ' + l).join('\n');
    } else if (kind === 'quote') {
      out = lines.map(l => /^>\s?/.test(l) ? l : '> ' + l).join('\n');
    } else if (kind === 'ul') {
      out = lines.map(l => /^\s*[-*+]\s+/.test(l) ? l : '- ' + l).join('\n');
    } else if (kind === 'ol') {
      out = lines.map((l, i) => /^\s*\d+\.\s+/.test(l) ? l : (i + 1) + '. ' + l).join('\n');
    } else {
      return;
    }
    replaceRange(r.ls, r.le, out, r.ls, r.ls + out.length);
  }

  function duplicateLine() {
    const r = lineRange();
    const insertAt = r.le;
    replaceRange(insertAt, insertAt, '\n' + r.text, insertAt + 1, insertAt + 1 + r.text.length);
  }

  function deleteLine() {
    const r = lineRange();
    let start = r.ls;
    let end = r.next === -1 ? r.le : r.next + 1;
    if (r.next === -1 && r.ls > 0) start = r.ls - 1;
    replaceRange(start, end, '', start, start);
  }

  function moveLine(dir) {
    const r = lineRange();
    const v = r.value;
    if (dir < 0) {
      if (r.ls === 0) return;
      const prevStart = v.lastIndexOf('\n', r.ls - 2) + 1;
      const prevLine = v.slice(prevStart, r.ls - 1);
      const text = r.text + '\n' + prevLine;
      replaceRange(prevStart, r.le, text, prevStart, prevStart + r.text.length);
    } else {
      if (r.le >= v.length) return;
      const nextStart = r.le + 1;
      let nextEnd = v.indexOf('\n', nextStart);
      if (nextEnd === -1) nextEnd = v.length;
      const nextLine = v.slice(nextStart, nextEnd);
      const text = nextLine + '\n' + r.text;
      const selStart = r.ls + nextLine.length + 1;
      replaceRange(r.ls, nextEnd, text, selStart, selStart + r.text.length);
    }
  }

  function indentSelection(outdent) {
    const r = lineRange();
    if (r.ls === r.le && ta.selectionStart === ta.selectionEnd && !outdent) {
      const pos = ta.selectionStart;
      replaceRange(pos, pos, '  ', pos + 2, pos + 2);
      return;
    }
    const lines = r.text.split('\n');
    const out = lines.map(l => {
      if (outdent) return l.replace(/^( {1,2}|\t)/, '');
      return '  ' + l;
    }).join('\n');
    replaceRange(r.ls, r.le, out, r.ls, r.ls + out.length);
  }

  // ---- Safe Markdown preview ----
  function appendInline(parent, text) {
    const tokenRe = /(\*\*[^*\n]+\*\*|__[^_\n]+__|\*[^*\n]+\*|_[^_\n]+_|~~[^~\n]+~~|`{3}[^`\n]+`{3}|`{2}[^`\n]+`{2}|`[^`\n]+`|\[[^\]\n]+\]\([^)\s]+\))/g;
    let last = 0;
    let m;
    while ((m = tokenRe.exec(text)) !== null) {
      if (m.index > last) parent.appendChild(document.createTextNode(text.slice(last, m.index)));
      const tok = m[0];
      if (tok.startsWith('`')) {
        let ticks = 0;
        while (tok[ticks] === '`') ticks++;
        const code = document.createElement('code');
        code.textContent = tok.slice(ticks, -ticks);
        parent.appendChild(code);
      } else if (tok.startsWith('**') || tok.startsWith('__')) {
        const strong = document.createElement('strong');
        appendInline(strong, tok.slice(2, -2));
        parent.appendChild(strong);
      } else if (tok.startsWith('~~')) {
        const del = document.createElement('del');
        appendInline(del, tok.slice(2, -2));
        parent.appendChild(del);
      } else if (tok.startsWith('*') || tok.startsWith('_')) {
        const em = document.createElement('em');
        appendInline(em, tok.slice(1, -1));
        parent.appendChild(em);
      } else if (tok.startsWith('[')) {
        const close = tok.indexOf('](');
        const label = tok.slice(1, close);
        const url = tok.slice(close + 2, -1).trim();
        if (/^(https?:\/\/|mailto:|\/(?!\/))/i.test(url)) {
          const a = document.createElement('a');
          a.href = url;
          a.textContent = label;
          a.target = '_blank';
          a.rel = 'noopener noreferrer';
          parent.appendChild(a);
        } else {
          parent.appendChild(document.createTextNode(tok));
        }
      }
      last = m.index + tok.length;
    }
    if (last < text.length) parent.appendChild(document.createTextNode(text.slice(last)));
  }

  function appendLines(parent, lines) {
    lines.forEach((line, i) => {
      if (i > 0) parent.appendChild(document.createElement('br'));
      appendInline(parent, line);
    });
  }

  function renderMarkdown(text) {
    const frag = document.createDocumentFragment();
    if (!text.trim()) {
      const p = document.createElement('p');
      p.className = 'muted';
      p.textContent = tr('Nothing to preview.');
      frag.appendChild(p);
      return frag;
    }
    const lines = text.replace(/\r\n/g, '\n').split('\n');
    let i = 0;
    const isBlockStart = (line) => /^(#{1,6}\s+|>\s?|[-*+]\s+|\d+\.\s+|`{3,}|~{3,}|---+\s*$|___+\s*$)/.test(line);
    while (i < lines.length) {
      const line = lines[i];
      if (!line.trim()) { i++; continue; }
      const fence = /^\s*(`{3,}|~{3,})(.*)$/.exec(line);
      if (fence) {
        const marker = fence[1];
        const markerChar = marker[0];
        const info = fence[2].trim();
        const pre = document.createElement('pre');
        const code = document.createElement('code');
        if (info.length > marker.length && info.endsWith(marker)) {
          // Single-line fenced code such as ```text``` must not swallow following markdown.
          code.textContent = info.slice(0, -marker.length);
          pre.appendChild(code);
          frag.appendChild(pre);
          i++;
          continue;
        }
        i++;
        const codeLines = [];
        while (i < lines.length) {
          const t = lines[i].trim();
          if (t.length >= marker.length && t[0] === markerChar && t.split(markerChar).join('') === '') {
            i++;
            break;
          }
          codeLines.push(lines[i++]);
        }
        code.textContent = codeLines.join('\n');
        pre.appendChild(code);
        frag.appendChild(pre);
        continue;
      }
      const h = /^(#{1,6})\s+(.*)$/.exec(line);
      if (h) {
        const el = document.createElement('h' + Math.min(6, h[1].length));
        appendInline(el, h[2]);
        frag.appendChild(el);
        i++;
        continue;
      }
      if (/^\s*([-*_])(\s*\1){2,}\s*$/.test(line)) {
        frag.appendChild(document.createElement('hr'));
        i++;
        continue;
      }
      if (/^>\s?/.test(line)) {
        const quoteLines = [];
        while (i < lines.length && /^>\s?/.test(lines[i])) quoteLines.push(lines[i++].replace(/^>\s?/, ''));
        const bq = document.createElement('blockquote');
        const p = document.createElement('p');
        appendLines(p, quoteLines);
        bq.appendChild(p);
        frag.appendChild(bq);
        continue;
      }
      if (/^\s*[-*+]\s+/.test(line)) {
        const ul = document.createElement('ul');
        while (i < lines.length && /^\s*[-*+]\s+/.test(lines[i])) {
          const li = document.createElement('li');
          appendInline(li, lines[i++].replace(/^\s*[-*+]\s+/, ''));
          ul.appendChild(li);
        }
        frag.appendChild(ul);
        continue;
      }
      if (/^\s*\d+\.\s+/.test(line)) {
        const ol = document.createElement('ol');
        while (i < lines.length && /^\s*\d+\.\s+/.test(lines[i])) {
          const li = document.createElement('li');
          appendInline(li, lines[i++].replace(/^\s*\d+\.\s+/, ''));
          ol.appendChild(li);
        }
        frag.appendChild(ol);
        continue;
      }
      const paraLines = [];
      while (i < lines.length && lines[i].trim() && !isBlockStart(lines[i])) paraLines.push(lines[i++]);
      if (!paraLines.length) paraLines.push(lines[i++]);
      const p = document.createElement('p');
      appendLines(p, paraLines);
      frag.appendChild(p);
    }
    return frag;
  }

  let previewTimer = 0;
  function updatePreview() {
    clearTimeout(previewTimer);
    previewTimer = setTimeout(() => {
      const frag = renderMarkdown(ta.value);
      preview.replaceChildren(frag);
    }, 80);
  }

  function clearIssues() {
    matches = [];
    renderHighlights();
    renderEmptyState();
    if (statusEl) { statusEl.textContent = ''; statusEl.classList.remove('error'); }
  }

  function onInput() {
    updateCounts();
    updatePreview();
    closePopover();
    lastCheckOk = false;
    lastCheckedText = null;
    if (!ta.value.trim()) {
      clearIssues();
      lastCheckedText = '';
      lastCheckOk = true;
    }
    // Keep previous highlights/results visible until the next poll response;
    // unchanged issues are then reused instead of wiped/rebuilt.
  }

  // ---- Toolbar ----
  const toolbar = document.querySelector('.editor-toolbar');
  if (toolbar) {
    toolbar.addEventListener('mousedown', (e) => {
      if (e.target.closest('button')) e.preventDefault();
    });
  }
  document.querySelectorAll('[data-md]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const k = btn.dataset.md;
      if (k === 'bold') wrapSelection('**', '**', 'bold text');
      else if (k === 'italic') wrapSelection('*', '*', 'italic text');
      else if (k === 'strike') wrapSelection('~~', '~~', 'strikethrough');
      else if (k === 'code') wrapSelection('`', '`', 'code');
      else if (k === 'link') insertLink();
      else prefixLines(k);
    });
  });

  // Link needs its own selection range after label; simple specialized helper.
  function insertLink() {
    const start = ta.selectionStart;
    const end = ta.selectionEnd;
    const label = ta.value.slice(start, end) || 'link text';
    const url = 'https://';
    const text = '[' + label + '](' + url + ')';
    const urlStart = start + 1 + label.length + 2;
    replaceRange(start, end, text, urlStart, urlStart + url.length);
  }

  // ---- Keybindings ----
  function editorKeydown(e) {
    const mod = e.ctrlKey || e.metaKey;
    const key = (e.key || '').toLowerCase();
    if (mod && !e.altKey) {
      if (key === 'b' && !e.shiftKey) { e.preventDefault(); wrapSelection('**', '**', 'bold text'); return; }
      if (key === 'i' && !e.shiftKey) { e.preventDefault(); wrapSelection('*', '*', 'italic text'); return; }
      if (key === 'e' && !e.shiftKey) { e.preventDefault(); wrapSelection('`', '`', 'code'); return; }
      if (key === 'l' && !e.shiftKey) { e.preventDefault(); insertLink(); return; }
      if (key === 'x' && e.shiftKey) { e.preventDefault(); wrapSelection('~~', '~~', 'strikethrough'); return; }
      if (key === 'd' && !e.shiftKey) { e.preventDefault(); duplicateLine(); return; }
      if (key === 'k' && e.shiftKey) { e.preventDefault(); deleteLine(); return; }
      if (key === 'enter') { e.preventDefault(); runCheck(); return; }
    }
    if (e.altKey && !mod && (e.key === 'ArrowUp' || e.key === 'ArrowDown')) {
      e.preventDefault();
      moveLine(e.key === 'ArrowUp' ? -1 : 1);
      return;
    }
    if (e.key === 'Tab') {
      e.preventDefault();
      indentSelection(e.shiftKey);
    }
  }

  // ---- Check text ----
  function showStatus(text, isError) {
    if (!statusEl) return;
    statusEl.textContent = text;
    statusEl.classList.toggle('error', !!isError);
  }

  function buildMatchCard(m) {
    const card = document.createElement('div');
    card.className = 'match';
    const msg = document.createElement('div');
    msg.className = 'match-message';
    msg.textContent = m.message || tr('(no message)');
    card.appendChild(msg);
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
    return card;
  }

  function renderEmptyState() {
    if (!resultsEl) return;
    const box = document.createElement('div');
    box.className = 'empty-state';
    const strong = document.createElement('strong');
    strong.textContent = tr('No errors found!');
    const span = document.createElement('span');
    span.textContent = tr('The text is clean.');
    box.append(strong, span);
    resultsEl.replaceChildren(box);
    renderedMatchKeys = [];
    matchCardCache = new Map();
  }

  function renderMatches(data) {
    if (!resultsEl) return;
    const list = data.matches || [];
    const counts = new Map();
    const keys = [];
    const entries = [];
    list.forEach((m) => {
      const base = [m.rule_id || '', m.offset, m.length, m.message || '', (m.suggestions || []).join('\u0001')].join('|');
      const n = (counts.get(base) || 0) + 1;
      counts.set(base, n);
      const key = base + '#' + n;
      keys.push(key);
      entries.push([key, m]);
    });
    if (JSON.stringify(keys) === JSON.stringify(renderedMatchKeys)) return;
    if (list.length === 0) {
      renderEmptyState();
      return;
    }
    const nextCache = new Map();
    const frag = document.createDocumentFragment();
    entries.forEach(([key, m]) => {
      let card = matchCardCache.get(key);
      if (!card) card = buildMatchCard(m);
      nextCache.set(key, card);
      frag.appendChild(card);
    });
    resultsEl.replaceChildren(frag);
    renderedMatchKeys = keys;
    matchCardCache = nextCache;
  }

  async function runCheck() {
    if (checking) return;
    const text = ta.value;
    const requestedLanguage = langSel ? langSel.value : 'auto';
    if (!text.trim()) {
      clearIssues();
      lastCheckedText = '';
      lastCheckOk = true;
      return;
    }
    checking = true;
    closePopover();
    try {
      const resp = await fetch('/dashboard/playground/check', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
        body: JSON.stringify({ language: requestedLanguage, text, source: 'editor' }),
        credentials: 'same-origin'
      });
      let data = null;
      try { data = await resp.json(); } catch (e) {}
      if (!resp.ok) {
        lastCheckOk = false;
        showStatus(tr('Request failed:') + ' ' + (data && data.error ? data.error : 'HTTP ' + resp.status), true);
        return;
      }
      // Ignore stale responses if the user typed or changed language mid-request.
      if (ta.value !== text || (langSel ? langSel.value : 'auto') !== requestedLanguage) {
        lastCheckOk = false;
        return;
      }
      if (requestedLanguage === 'auto' && data.language) {
        lastDetected = data.language;
        updateDetectedDisplay();
      }
      const elapsed = typeof data.elapsed_ms === 'number' ? data.elapsed_ms.toFixed(1) : '?';
      const newMatches = Array.isArray(data.matches) ? data.matches : [];
      const oldKey = JSON.stringify(matches);
      const newKey = JSON.stringify(newMatches);
      matches = newMatches;
      const count = matches.length;
      lastCheckedText = text;
      lastCheckOk = true;
      if (newKey !== oldKey || lastHighlightedText !== text) renderHighlights();
      if (newKey !== oldKey) renderMatches(data);
      showStatus('HTTP ' + data.status + ' · ' + elapsed + ' ms · ' + tr('language') + ' ' + (data.language || '?') + ' · ' + count + ' ' + tr(count === 1 ? 'match' : 'matches'), false);
    } catch (e) {
      lastCheckOk = false;
      showStatus(tr('Request failed: network or gateway error.'), true);
    } finally {
      checking = false;
    }
  }

  ta.addEventListener('input', onInput);
  ta.addEventListener('keydown', editorKeydown);
  ta.addEventListener('scroll', syncHighlightScroll);
  window.addEventListener('resize', () => { closePopover(); syncHighlightScroll(); });
  if (highlights) {
    highlights.addEventListener('click', (e) => {
      const mark = e.target.closest('.inline-mark');
      if (!mark) return;
      e.preventDefault();
      e.stopPropagation();
      const idx = Number(mark.dataset.idx);
      const match = matches[idx];
      if (match) {
        ta.setSelectionRange(match.offset, match.offset + match.length);
        showPopover(match, mark);
      }
    });
  }
  if (popClose) popClose.addEventListener('click', closePopover);
  document.addEventListener('click', (e) => {
    if (!popover || popover.hidden) return;
    if (popover.contains(e.target) || e.target.closest('.inline-mark')) return;
    closePopover();
  });
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') closePopover();
  });
  if (langSel) {
    langSel.addEventListener('change', () => {
      if (langSel.value === 'auto') {
        updateDetectedDisplay();
      } else {
        lastDetected = '';
        updateDetectedDisplay();
      }
      lastCheckOk = false;
      lastCheckedText = null;
      matches = [];
      renderHighlights();
      closePopover();
    });
  }
  function pollLoop() {
    clearTimeout(pollTimer);
    const due = ta.value.trim() && (!lastCheckOk || ta.value !== lastCheckedText);
    if (due) {
      runCheck().finally(() => {
        pollTimer = setTimeout(pollLoop, EDITOR_POLL_MS);
      });
    } else {
      pollTimer = setTimeout(pollLoop, EDITOR_POLL_MS);
    }
  }
  setupSplitter();
  const userNameMeta = document.querySelector('meta[name="user-name"]');
  const draftKey = window.__plEditorDraftKey || ('ltEditorDraft:' + ((userNameMeta && userNameMeta.content) ? userNameMeta.content : 'default'));
  try {
    let savedDraft;
    try {
      savedDraft = window.localStorage.getItem(draftKey);
    } catch (e) {
      savedDraft = (typeof window.__plEditorDraft === 'string') ? window.__plEditorDraft : null;
    }
    if (savedDraft && !ta.value.trim()) ta.value = savedDraft;
  } catch (e) {}
  let draftTimer = 0;
  const saveDraft = () => {
    try {
      if (ta.value) window.localStorage.setItem(draftKey, ta.value);
      else window.localStorage.removeItem(draftKey);
    } catch (e) {}
  };
  ta.addEventListener('input', () => {
    clearTimeout(draftTimer);
    draftTimer = setTimeout(saveDraft, 300);
  });
  window.addEventListener('pagehide', saveDraft);
  updateCounts();
  updatePreview();
  updateDetectedDisplay();
  document.documentElement.classList.remove('editor-booting');
  pollTimer = setTimeout(pollLoop, 150);
})();
