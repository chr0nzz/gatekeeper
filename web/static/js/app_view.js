(function () {
  function randomSecret() {
    var bytes = new Uint8Array(32);
    crypto.getRandomValues(bytes);
    return Array.from(bytes).map(function (b) { return b.toString(16).padStart(2, '0'); }).join('');
  }

  document.querySelectorAll('[data-new-secret]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var input = document.getElementById(btn.dataset.newSecret);
      input.value = randomSecret();
      navigator.clipboard.writeText(input.value).then(function () { btn.textContent = 'Copied'; }).catch(function () {});
    });
  });

  document.querySelectorAll('[data-copy-from]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      navigator.clipboard.writeText(document.getElementById(btn.dataset.copyFrom).value).then(function () {
        btn.textContent = 'Copied';
      }).catch(function () {});
    });
  });

  var form = document.getElementById('new-app');
  if (form) {
    var touched = form.client_id.value !== '';
    form.client_id.addEventListener('input', function () { touched = true; });
    form.elements.name.addEventListener('input', function () {
      if (!touched) form.client_id.value = form.elements.name.value.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '');
    });
  }

  var file = document.getElementById('icon-file');
  if (file) {
    file.addEventListener('change', function () {
      document.getElementById('icon-name').textContent = file.files.length ? file.files[0].name : '';
    });
  }

  document.querySelectorAll('[data-test-client]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var dialog = document.getElementById('client-test-dialog');
      var body = document.getElementById('client-test-body');
      var link = document.getElementById('client-test-auth-link');
      link.style.display = 'none';
      body.textContent = '';
      fetch(btn.dataset.testClient).then(function (res) { return res.json(); }).then(function (data) {
        data.checks.forEach(function (check) {
          var row = document.createElement('div');
          var text = document.createElement('span');
          var state = document.createElement('span');
          text.textContent = check.label + (check.note ? ': ' + check.note : '');
          state.textContent = check.ok ? 'Good' : 'Fix';
          state.className = check.ok ? 'good' : 'bad';
          row.append(text, state);
          body.append(row);
        });
        if (data.auth_url) {
          link.href = data.auth_url;
          link.style.display = '';
        }
        dialog.showModal();
      }).catch(function () { window.alert('The check did not run. Reload the page and try again.'); });
    });
  });
})();
