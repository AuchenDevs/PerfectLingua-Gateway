(function () {
  'use strict';
  const body = document.body;
  if (!body) return;
  const ok = body.dataset.oauthResult === 'ok';
  const target = body.dataset.oauthTarget || '/';
  const error = body.dataset.oauthError || '';
  const payload = { type: 'perfectlingua-oauth', ok: ok, target: target, error: error };
  if (window.opener && !window.opener.closed) {
    try {
      window.opener.postMessage(payload, window.location.origin);
    } catch (e) {}
    window.close();
    return;
  }
  window.location.replace(ok ? target : '/');
})();
