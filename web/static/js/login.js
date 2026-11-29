document.addEventListener('DOMContentLoaded', function () {
  var ways = document.getElementById('ways');
  var otherWays = document.getElementById('other-ways');
  var pwField = document.getElementById('pw-field');
  var loginMode = document.getElementById('login-mode');
  var submitBtn = document.getElementById('login-submit');
  var loginForm = document.getElementById('login-form');
  var remembered = loginMode ? 'gk_login_mode' : 'gk_admin_login_mode';
  var qrPanel = document.getElementById('qr-panel');
  var qrImg = document.getElementById('qr-img');
  var qrStatus = document.getElementById('qr-status');

  var qrPollTimer = null;
  var qrToken = null;

  function stopQR() {
    if (qrPollTimer) { clearInterval(qrPollTimer); qrPollTimer = null; }
    qrToken = null;
  }

  function startQR() {
    stopQR();
    qrStatus.textContent = 'Loading...';
    qrImg.removeAttribute('src');

    var oidcRequest = document.querySelector('input[name="oidc_request"]');
    var redirectURI = document.querySelector('input[name="redirect_uri"]');
    var params = new URLSearchParams();
    if (oidcRequest && oidcRequest.value) params.set('oidc_request', oidcRequest.value);
    if (redirectURI && redirectURI.value) params.set('redirect_uri', redirectURI.value);
    var qs = params.toString() ? '?' + params.toString() : '';

    fetch('/login/qr/begin' + qs, { method: 'POST' })
      .then(function (r) { return r.json(); })
      .then(function (data) {
        qrToken = data.token;
        qrImg.src = data.qr;
        qrStatus.textContent = 'Scan this with the camera on a phone that is signed in.';
        qrPollTimer = setInterval(pollQR, 2000);
      })
      .catch(function () { qrStatus.textContent = 'The QR code did not load. Try again.'; });
  }

  function pollQR() {
    if (!qrToken) return;
    fetch('/login/qr/poll?token=' + encodeURIComponent(qrToken))
      .then(function (r) { return r.json(); })
      .then(function (data) {
        if (data.status === 'approved') {
          stopQR();
          qrStatus.textContent = 'Signing you in...';
          window.location.href = data.redirect || '/';
        } else if (data.status === 'expired') {
          stopQR();
          qrStatus.textContent = 'This code is too old. Getting a new one...';
          setTimeout(startQR, 1500);
        }
      })
      .catch(function () {});
  }

  function show(mode) {
    var form = mode === 'password' || mode === 'passwordless';
    ways.hidden = mode !== '';
    loginForm.hidden = !form;
    if (qrPanel) qrPanel.hidden = mode !== 'qr';
    otherWays.hidden = mode === '';
    if (pwField) pwField.hidden = mode !== 'password';
    if (loginMode) loginMode.value = mode;
    if (submitBtn) submitBtn.textContent = mode === 'password' ? 'Sign in' : 'Email me a code';
    if (form) loginForm.elements.email.focus();
    if (mode === 'qr') startQR(); else stopQR();
    if (mode !== 'qr') { try { localStorage.setItem(remembered, mode); } catch (e) {} }
  }

  ways.querySelectorAll('[data-mode]').forEach(function (way) {
    way.addEventListener('click', function () { show(way.dataset.mode); });
  });
  otherWays.addEventListener('click', function () { show(''); });

  var passkey = document.getElementById('gk-passkey-login-btn');
  if (!window.PublicKeyCredential) passkey.hidden = true;
  var start = ways.dataset.start;
  if (!start) { try { start = localStorage.getItem(remembered); } catch (e) {} }
  if (start && ways.querySelector('[data-mode="' + start + '"]') && start !== 'qr') show(start);
});
