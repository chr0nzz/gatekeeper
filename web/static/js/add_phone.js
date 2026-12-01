document.addEventListener('DOMContentLoaded', function () {
  var root = document.getElementById('add-phone');
  var body = new URLSearchParams({ token: root.dataset.token, csrf_token: root.dataset.csrf });

  function show(step) {
    root.querySelectorAll('[data-step]').forEach(function (el) { el.hidden = el.dataset.step !== step; });
  }

  function poll() {
    fetch('/devices/add/status', { method: 'POST', body: body, redirect: 'error' })
      .then(function (r) { if (!r.ok) throw new Error(); return r.json(); })
      .then(function (data) {
        if (data.status === 'scanned') {
          root.querySelector('[data-device]').textContent = data.device;
          root.querySelector('[data-ip]').textContent = data.ip;
          root.querySelector('[data-number]').textContent = data.number;
        }
        show(data.status);
        if (data.status !== 'expired') setTimeout(poll, 2000);
      })
      .catch(function () { setTimeout(poll, 4000); });
  }
  setTimeout(poll, 2000);
});
