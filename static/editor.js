(function () {
  'use strict';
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
  let prevText = ''; // text the current matches refer to
  let hasResults = false;
  let blocked = false; // 4xx: wait for a text or language change
  let expired = false;
  let backoff = 0;
  let retryAt = 0;
  const EDITOR_POLL_MS = 2500;
  const MAX_BACKOFF_MS = 60000;
  const maxBytes = Number(ta.dataset.maxBytes) || 0;
  const limitEl = document.getElementById('editor-limit');
  const issueCount = document.getElementById('issue-count');
  const userMeta = document.querySelector('meta[name="user-name"]');
  const draftKey = userMeta && userMeta.content ? 'plDraft:' + userMeta.content : '';
  let draftTimer = 0;
  let loggingOut = false;

  const WORD_RE = /[\p{L}\p{N}]+(?:['’\-][\p{L}\p{N}]+)*/gu;

  function countWords(text) {
    const m = text.match(WORD_RE);
    return m ? m.length : 0;
  }

  function updateCounts() {
    const text = ta.value;
    if (wordCount) wordCount.textContent = countWords(text) + (countWords(text) === 1 ? ' word' : ' words');
    if (charCount) charCount.textContent = text.length + (text.length === 1 ? ' character' : ' characters');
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

  // Keeps matches outside the edited span (shifting the later ones); drops the rest.
  function shiftMatches(oldText, newText, list) {
    if (oldText === newText) return list;
    const max = Math.min(oldText.length, newText.length);
    let pre = 0;
    while (pre < max && oldText[pre] === newText[pre]) pre++;
    let suf = 0;
    while (suf < max - pre && oldText[oldText.length - 1 - suf] === newText[newText.length - 1 - suf]) suf++;
    const oldEnd = oldText.length - suf;
    const delta = newText.length - oldText.length;
    const word = /[\p{L}\p{N}]/u;
    const joined = (t, i) => word.test(t.charAt(i - 1)) && word.test(t.charAt(i));
    const out = [];
    list.forEach((m) => {
      const end = m.offset + m.length;
      // A letter typed right against a word changes that word too.
      if (end <= pre && !(end === pre && joined(newText, end))) out.push(m);
      else if (m.offset >= oldEnd && !(m.offset === oldEnd && joined(newText, m.offset + delta))) {
        out.push(delta ? Object.assign({}, m, { offset: m.offset + delta }) : m);
      }
    });
    return out;
  }

  function renderHighlights() {
    lastHighlightedText = ta.value;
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
    syncHighlightScroll();
  }

  function closePopover() {
    if (popover) popover.hidden = true;
  }

  function suggestionButton(match, s) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.textContent = s === '' ? 'Remove' : s.trim() ? s : 'Single space';
    btn.addEventListener('click', (e) => {
      e.stopPropagation();
      applySuggestion(match, s);
    });
    return btn;
  }

  function showPopover(match, anchor, fromKeyboard) {
    if (!popover || !match) return;
    const sev = severityOf(match);
    popSev.textContent = sev;
    popSev.className = 'sev-label sev-' + sev;
    if (popTitle) {
      popTitle.textContent = match.rule_description || '';
      popTitle.hidden = !match.rule_description;
    }
    popMsg.textContent = match.message || match.short_message || '(no message)';
    popSug.replaceChildren();
    const allSuggestions = Array.isArray(match.suggestions) ? match.suggestions : [];
    const suggestions = allSuggestions.slice(0, 12);
    popSug.className = allSuggestions.length >= 12 ? 'popover-suggestions is-max' : 'popover-suggestions';
    if (!suggestions.length) {
      const empty = document.createElement('span');
      empty.className = 'popover-empty';
      empty.textContent = 'No suggestions.';
      popSug.appendChild(empty);
    } else {
      suggestions.forEach((s) => popSug.appendChild(suggestionButton(match, s)));
    }
    popover.hidden = false;
    const rect = anchor.getBoundingClientRect();
    const pr = popover.getBoundingClientRect();
    let left = Math.min(Math.max(8, rect.left), Math.max(8, window.innerWidth - pr.width - 8));
    let top = rect.bottom + 8;
    if (top + pr.height > window.innerHeight - 8) top = Math.max(8, rect.top - pr.height - 8);
    popover.style.left = left + 'px';
    popover.style.top = top + 'px';
    if (fromKeyboard) {
      const first = popSug.querySelector('button') || popClose;
      if (first) first.focus();
    }
  }

  function applySuggestion(match, replacement) {
    closePopover();
    if (ta.value !== lastHighlightedText || matches.indexOf(match) === -1) return;
    matches = matches.filter((x) => x !== match);
    const start = match.offset;
    const end = Math.min(ta.value.length, match.offset + match.length);
    replaceRange(start, end, replacement, start + replacement.length, start + replacement.length);
    renderIssues();
    ta.focus();
  }

  function updateDetectedDisplay() {
    const show = langSel && langSel.value === 'auto' && lastDetected;
    if (autoOption) autoOption.textContent = show ? 'Auto-detect (' + lastDetected + ')' : 'Auto-detect';
    if (detectedEl) {
      detectedEl.hidden = !show;
      detectedEl.textContent = show ? 'Detected: ' + lastDetected : '';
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
      inserted = text ? document.execCommand('insertText', false, text)
        : end > start && document.execCommand('delete');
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
        if (/^(https?:\/\/|mailto:|\/)/i.test(url)) {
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
      p.textContent = 'Nothing to preview.';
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

  function renderIssues() {
    closePopover();
    renderHighlights();
    if (issueCount) issueCount.textContent = hasResults ? String(matches.length) : '';
    if (!resultsEl) return;
    const frag = document.createDocumentFragment();
    matches.forEach((m) => frag.appendChild(buildMatchCard(m)));
    if (!matches.length && (!ta.value.trim() || (hasResults && ta.value === lastCheckedText))) {
      const p = document.createElement('p');
      p.className = 'muted';
      p.textContent = ta.value.trim() ? 'No issues found.' : 'Corrections appear here as you write.';
      frag.appendChild(p);
    }
    resultsEl.replaceChildren(frag);
  }

  function clearIssues() {
    matches = [];
    hasResults = false;
    renderIssues();
    if (!expired) showStatus('', false);
  }

  function utf8Length(text) {
    return new TextEncoder().encode(text).length;
  }

  function tooLongText(bytes) {
    return 'Too long to check: ' + bytes.toLocaleString('en-US') + ' of ' + maxBytes.toLocaleString('en-US') + ' bytes.';
  }

  function updateLimit() {
    if (!maxBytes) return;
    const bytes = utf8Length(ta.value);
    if (limitEl) {
      limitEl.hidden = bytes < maxBytes * 0.8;
      limitEl.textContent = bytes.toLocaleString('en-US') + ' of ' + maxBytes.toLocaleString('en-US') + ' bytes';
    }
    if (bytes > maxBytes && !expired) showStatus(tooLongText(bytes), true);
  }

  function saveDraft() {
    clearTimeout(draftTimer);
    if (!draftKey || loggingOut) return;
    try {
      if (ta.value) window.sessionStorage.setItem(draftKey, ta.value);
      else window.sessionStorage.removeItem(draftKey);
    } catch (e) {}
  }

  function onInput() {
    updateCounts();
    updatePreview();
    closePopover();
    clearTimeout(draftTimer);
    draftTimer = setTimeout(saveDraft, 300);
    const text = ta.value;
    const changed = text !== prevText;
    if (changed) {
      matches = shiftMatches(prevText, text, matches);
      prevText = text;
      blocked = false;
    }
    lastCheckOk = false;
    lastCheckedText = null;
    if (!text.trim()) {
      clearIssues();
      lastCheckedText = '';
      lastCheckOk = true;
    } else if (changed) {
      renderIssues();
    }
    updateLimit();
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
      if (key === 'enter') { e.preventDefault(); runCheck(true); return; }
    }
    if (e.altKey && !mod && e.key === 'Enter') {
      const pos = ta.selectionStart;
      const idx = matches.findIndex((m) => pos >= m.offset && pos <= m.offset + m.length);
      if (idx !== -1 && ta.value === lastHighlightedText) {
        e.preventDefault();
        showPopover(matches[idx], markFor(idx) || ta, true);
      }
      return;
    }
    if (e.altKey && !mod && (e.key === 'ArrowUp' || e.key === 'ArrowDown')) {
      e.preventDefault();
      moveLine(e.key === 'ArrowUp' ? -1 : 1);
      return;
    }
    // Escape, then Tab, leaves the textarea.
    if (e.key === 'Escape') { tabLeaves = true; return; }
    if (e.key === 'Tab') {
      if (tabLeaves) { tabLeaves = false; return; }
      e.preventDefault();
      indentSelection(e.shiftKey);
      return;
    }
    if (!['Shift', 'Control', 'Alt', 'Meta'].includes(e.key)) tabLeaves = false;
  }
  let tabLeaves = false;

  function markFor(idx) {
    return highlightsInner ? highlightsInner.querySelector('.inline-mark[data-idx="' + idx + '"]') : null;
  }

  function jumpTo(match) {
    if (ta.value !== lastHighlightedText) return;
    ta.blur();
    ta.setSelectionRange(match.offset, match.offset + match.length);
    ta.focus();
    const mark = markFor(matches.indexOf(match));
    if (mark) ta.scrollTop = Math.max(0, mark.offsetTop - ta.clientHeight / 2);
    syncHighlightScroll();
    ta.scrollIntoView({ block: 'nearest' });
  }

  // ---- Check text ----
  function showStatus(text, isError) {
    if (!statusEl) return;
    statusEl.textContent = text;
    statusEl.classList.toggle('error', !!isError);
  }

  function showExpired() {
    expired = true;
    showStatus('Session expired. ', true);
    if (!statusEl) return;
    const a = document.createElement('a');
    a.href = '/';
    a.textContent = 'Sign in to keep checking';
    statusEl.appendChild(a);
  }

  // Returns the delay in seconds.
  function scheduleRetry(retryAfter) {
    backoff = Math.min(MAX_BACKOFF_MS, backoff ? backoff * 2 : EDITOR_POLL_MS);
    const ms = Math.max(backoff, (Number(retryAfter) || 0) * 1000);
    retryAt = Date.now() + ms;
    return Math.ceil(ms / 1000);
  }

  function buildMatchCard(m) {
    const sev = severityOf(m);
    const card = document.createElement('div');
    card.className = 'match sev-' + sev;
    const jump = document.createElement('button');
    jump.type = 'button';
    jump.className = 'match-jump';
    const word = document.createElement('span');
    word.className = 'match-word';
    const marked = ta.value.slice(m.offset, m.offset + m.length);
    word.textContent = marked.trim() ? (marked.length > 60 ? marked.slice(0, 59) + '…' : marked) : 'spaces';
    const kind = document.createElement('span');
    kind.className = 'match-kind';
    kind.textContent = sev;
    jump.append(word, kind);
    jump.addEventListener('click', () => jumpTo(m));
    const msg = document.createElement('p');
    msg.className = 'match-message';
    msg.textContent = m.message || m.short_message || '(no message)';
    card.append(jump, msg);
    if (Array.isArray(m.suggestions) && m.suggestions.length) {
      const sug = document.createElement('div');
      sug.className = 'match-suggestions';
      m.suggestions.slice(0, 5).forEach((s) => sug.appendChild(suggestionButton(m, s)));
      card.appendChild(sug);
    }
    return card;
  }

  async function runCheck(force) {
    if (checking) return;
    const text = ta.value;
    const requestedLanguage = langSel ? langSel.value : 'auto';
    if (!text.trim()) {
      clearIssues();
      lastCheckedText = '';
      lastCheckOk = true;
      return;
    }
    const bytes = maxBytes ? utf8Length(text) : 0;
    if (bytes > maxBytes) {
      blocked = true;
      updateLimit();
      return;
    }
    if (force) blocked = false;
    checking = true;
    const slow = setTimeout(() => showStatus('Checking…', false), 600);
    const current = () => ta.value === text && (langSel ? langSel.value : 'auto') === requestedLanguage;
    try {
      const resp = await fetch('/dashboard/playground/check', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
        body: JSON.stringify({ language: requestedLanguage, text }),
        credentials: 'same-origin'
      });
      let data = null;
      try { data = await resp.json(); } catch (e) {}
      clearTimeout(slow);
      if (resp.status === 401 || resp.status === 403 || resp.redirected || (!data && resp.status < 429)) {
        showExpired();
        return;
      }
      if (resp.status === 429 || resp.status >= 500 || !data) {
        lastCheckOk = false;
        const secs = scheduleRetry(resp.headers.get('Retry-After'));
        showStatus('Check failed: ' + (data && data.error ? data.error : 'HTTP ' + resp.status) + '. Retrying in ' + secs + ' s.', true);
        return;
      }
      if (!resp.ok) {
        lastCheckOk = false;
        if (current()) blocked = true;
        showStatus('Check failed: ' + (data.error || 'HTTP ' + resp.status) + '.', true);
        return;
      }
      if (expired) {
        expired = false;
        clearTimeout(pollTimer);
        pollTimer = setTimeout(pollLoop, EDITOR_POLL_MS);
      }
      backoff = 0;
      retryAt = 0;
      // Ignore stale responses if the user typed or changed language mid-request.
      if (!current()) {
        lastCheckOk = false;
        showStatus('', false);
        return;
      }
      if (requestedLanguage === 'auto' && data.language) {
        lastDetected = data.language;
        updateDetectedDisplay();
      }
      const newMatches = Array.isArray(data.matches) ? data.matches : [];
      const changed = !hasResults || lastCheckedText !== text || JSON.stringify(newMatches) !== JSON.stringify(matches);
      lastCheckedText = text;
      lastCheckOk = true;
      hasResults = true;
      if (changed) {
        matches = newMatches;
        renderIssues();
      }
      const count = matches.length;
      showStatus(count ? count + (count === 1 ? ' issue' : ' issues') : 'No issues found', false);
    } catch (e) {
      lastCheckOk = false;
      showStatus("Can't reach the gateway. Retrying in " + scheduleRetry() + ' s.', true);
    } finally {
      clearTimeout(slow);
      checking = false;
    }
  }

  function setupTabs() {
    const names = ['issues', 'preview'];
    const tabs = names.map((n) => document.getElementById('tab-' + n));
    const panes = names.map((n) => document.getElementById('pane-' + n));
    if (tabs.concat(panes).some((el) => !el)) return;
    const KEY = 'ltEditorPane';
    const select = (i) => {
      tabs.forEach((tab, j) => {
        tab.setAttribute('aria-selected', String(i === j));
        tab.tabIndex = i === j ? 0 : -1;
        panes[j].hidden = i !== j;
      });
      try { window.localStorage.setItem(KEY, names[i]); } catch (e) {}
    };
    tabs.forEach((tab, i) => {
      tab.addEventListener('click', () => select(i));
      tab.addEventListener('keydown', (e) => {
        if (e.key !== 'ArrowLeft' && e.key !== 'ArrowRight') return;
        e.preventDefault();
        const next = (i + (e.key === 'ArrowRight' ? 1 : tabs.length - 1)) % tabs.length;
        select(next);
        tabs[next].focus();
      });
    });
    let saved = '';
    try { saved = window.localStorage.getItem(KEY); } catch (e) {}
    select(Math.max(0, names.indexOf(saved)));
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
      if (match && ta.value === lastHighlightedText) {
        ta.setSelectionRange(match.offset, match.offset + match.length);
        showPopover(match, mark);
      }
    });
  }
  if (popClose) popClose.addEventListener('click', () => { closePopover(); ta.focus(); });
  ta.addEventListener('blur', () => { tabLeaves = false; });
  window.addEventListener('pagehide', saveDraft);
  document.querySelectorAll('form[action="/logout"]').forEach((form) => {
    form.addEventListener('submit', () => {
      loggingOut = true;
      clearTimeout(draftTimer);
      try { if (draftKey) window.sessionStorage.removeItem(draftKey); } catch (e) {}
    });
  });
  document.addEventListener('click', (e) => {
    if (!popover || popover.hidden) return;
    if (popover.contains(e.target) || e.target.closest('.inline-mark')) return;
    closePopover();
  });
  document.addEventListener('keydown', (e) => {
    if (e.key !== 'Escape' || !popover || popover.hidden) return;
    const hadFocus = popover.contains(document.activeElement);
    closePopover();
    if (hadFocus) ta.focus();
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
      blocked = false;
      clearIssues();
    });
  }
  function pollLoop() {
    clearTimeout(pollTimer);
    if (expired) return;
    const wait = retryAt - Date.now();
    const due = wait <= 0 && !blocked && ta.value.trim() && (!lastCheckOk || ta.value !== lastCheckedText);
    const next = () => {
      const left = retryAt - Date.now();
      pollTimer = setTimeout(pollLoop, left > 0 ? Math.min(left, EDITOR_POLL_MS) : EDITOR_POLL_MS);
    };
    if (due) runCheck().finally(next);
    else next();
  }
  setupSplitter();
  setupTabs();
  try {
    if (draftKey && !ta.value) ta.value = window.sessionStorage.getItem(draftKey) || '';
  } catch (e) {}
  prevText = ta.value;
  updateLimit();
  updateCounts();
  updatePreview();
  updateDetectedDisplay();
  pollTimer = setTimeout(pollLoop, 150);
})();
