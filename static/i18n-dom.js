(function () {
  'use strict';
  const dict = window.PL_I18N || {};
  const lang = window.PL_LANG || 'en';
  if (lang === 'en' || Object.keys(dict).length === 0) return;

  function translateString(value) {
    if (!value) return value;
    const trimmed = value.trim();
    if (!trimmed) return value;
    if (Object.prototype.hasOwnProperty.call(dict, trimmed)) {
      return value.replace(trimmed, dict[trimmed]);
    }
    return value;
  }

  function translateNode(node) {
    if (!node) return;
    if (node.nodeType === 3) {
      const next = translateString(node.nodeValue || '');
      if (next !== node.nodeValue) node.nodeValue = next;
      return;
    }
    if (node.nodeType !== 1) return;
    const tag = node.tagName;
    if (tag === 'SCRIPT' || tag === 'STYLE' || tag === 'CODE' || tag === 'PRE') return;
    for (const attr of ['placeholder', 'title', 'aria-label']) {
      const raw = node.getAttribute(attr);
      if (!raw) continue;
      const next = translateString(raw);
      if (next !== raw) node.setAttribute(attr, next);
    }
    if (tag === 'INPUT' && (node.type === 'submit' || node.type === 'button') && node.value) {
      node.value = translateString(node.value);
    }
    if (tag === 'TEXTAREA') return;
    for (const child of node.childNodes) translateNode(child);
  }

  function translateDocument() {
    if (document.documentElement) translateNode(document.documentElement);
  }

  window.PL_TRANSLATE_DOM = translateDocument;
  translateDocument();
  if (document.documentElement) document.documentElement.classList.remove('i18n-loading');
})();
