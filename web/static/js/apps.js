(function () {
  var grid = document.getElementById('key-grid');
  if (!grid) return;
  var dialog = document.getElementById('key-dialog');
  var text = document.getElementById('key-dialog-text');
  var all = document.getElementById('key-dialog-all');
  var own = document.getElementById('key-dialog-own');
  var pending = null;

  function send(slot, mode) {
    var body = new URLSearchParams({
      csrf_token: grid.dataset.csrf,
      key: slot.dataset.app,
      user_id: slot.dataset.user,
      give: slot.dataset.state === 'none' ? '1' : '0',
      mode: mode || ''
    });
    slot.disabled = true;
    fetch(grid.dataset.url, { method: 'POST', body: body }).then(function (res) {
      return res.json().then(function (data) { return { status: res.status, data: data }; });
    }).then(function (res) {
      slot.disabled = false;
      if (res.status === 200) {
        window.location.reload();
        return;
      }
      if (res.status !== 409) throw new Error('failed');
      pending = slot;
      if (res.data.open) {
        text.textContent = 'This app is open to everyone. Give it its own rule with everyone in it, except this person?';
        all.style.display = 'none';
      } else {
        text.textContent = 'This rule also covers ' + res.data.shared.join(', ') + '.';
        all.style.display = '';
      }
      dialog.showModal();
    }).catch(function () {
      slot.disabled = false;
      window.alert('That did not work. Reload the page and try again.');
    });
  }

  grid.addEventListener('click', function (e) {
    var slot = e.target.closest('[data-app][data-user]');
    if (slot) send(slot, '');
  });
  [[all, 'all'], [own, 'own']].forEach(function (pair) {
    pair[0].addEventListener('click', function () {
      dialog.close();
      if (pending) send(pending, pair[1]);
    });
  });
})();
