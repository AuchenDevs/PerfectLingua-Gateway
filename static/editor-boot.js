(function () {
  'use strict';
  var root = document.documentElement;
  if (!root) return;
  root.classList.add('editor-booting');
  try {
    var raw = window.localStorage.getItem('ltEditorSplitPct');
    var n = raw !== null ? Number(raw) : 55;
    if (!Number.isFinite(n) || n <= 0) n = 55;
    n = Math.min(80, Math.max(25, n));
    root.style.setProperty('--editor-left', n.toFixed(2) + '%');
  } catch (e) {}
  try {
    var meta = document.querySelector('meta[name="user-name"]');
    var key = 'ltEditorDraft:' + ((meta && meta.content) ? meta.content : 'default');
    window.__plEditorDraftKey = key;
    window.__plEditorDraft = window.localStorage.getItem(key) || '';
  } catch (e) {
    window.__plEditorDraft = '';
  }
  window.setTimeout(function () { root.classList.remove('editor-booting'); }, 1500);
})();
