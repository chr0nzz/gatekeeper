(function () {
  if (!document.querySelector('.log-page[data-live]')) return;
  function refresh() {
    if (document.hidden || String(window.getSelection())) return;
    fetch(location.href).then(function (res) {
      if (res.redirected) { location.reload(); return ''; }
      return res.ok ? res.text() : '';
    }).then(function (html) {
      var next = html && new DOMParser().parseFromString(html, 'text/html').getElementById('log-list');
      if (next) document.getElementById('log-list').replaceWith(next);
    }).catch(function () {});
  }
  setInterval(refresh, 15000);
  document.addEventListener('visibilitychange', refresh);
})();
