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
        if (mode || !slot.classList.contains('slot')) {
          window.location.reload();
          return;
        }
        var has = slot.dataset.state === 'none';
        slot.dataset.state = has ? 'key' : 'none';
        slot.classList.toggle('is-key', has);
        slot.classList.toggle('is-none', !has);
        slot.classList.remove('is-used');
        slot.setAttribute('aria-pressed', has ? 'true' : 'false');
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
    if (slot && !slot.disabled) send(slot, '');
  });
  [[all, 'all'], [own, 'own']].forEach(function (pair) {
    pair[0].addEventListener('click', function () {
      dialog.close();
      if (pending) send(pending, pair[1]);
    });
  });

  grid.addEventListener('click', function (e) {
    var fold = e.target.closest('[data-fold]');
    if (!fold) return;
    var body = fold.closest('tbody').nextElementSibling;
    body.hidden = !body.hidden;
    fold.setAttribute('aria-expanded', body.hidden ? 'false' : 'true');
  });

  var card = document.createElement('div');
  card.className = 'slot-card';
  card.hidden = true;
  card.setAttribute('aria-hidden', 'true');
  document.body.appendChild(card);
  var lit = [];

  function hideCard() {
    card.hidden = true;
    lit.forEach(function (el) { el.classList.remove('row-on', 'col-on'); });
    lit = [];
  }

  function showCard(slot) {
    var cell = slot.closest('td');
    var head = cell && grid.tHead && grid.tHead.rows[0].cells[cell.cellIndex];
    if (!head) return;
    hideCard();
    var row = cell.parentElement;
    var app = head.querySelector('span:not(.app-tile)').textContent;
    var name = row.querySelector('th[scope=row] b').textContent;
    var state = slot.dataset.state;
    var last = slot.dataset.last ? ', opened ' + slot.dataset.last : '';
    var line = state === 'none' ? 'No key' : (state === 'open' ? 'Open to everyone' : 'Has a key') + last;
    var b = document.createElement('b');
    b.textContent = app;
    var span = document.createElement('span');
    span.textContent = name + ', ' + line;
    var p = document.createElement('p');
    var em = document.createElement('em');
    em.textContent = state === 'none' ? 'give a key' : 'take the key';
    p.append('Click to ', em);
    card.replaceChildren(head.querySelector('.app-tile').cloneNode(true), b, span, p);
    row.classList.add('row-on');
    head.classList.add('col-on');
    lit = [row, head];
    card.hidden = false;
    var r = slot.getBoundingClientRect();
    var left = Math.min(Math.max(8, r.left + r.width / 2 - card.offsetWidth / 2), window.innerWidth - card.offsetWidth - 8);
    var top = r.top - card.offsetHeight - 10;
    card.style.left = left + 'px';
    card.style.top = (top < 8 ? r.bottom + 10 : top) + 'px';
  }

  if (grid.tHead && window.matchMedia('(hover: hover) and (pointer: fine)').matches) {
    grid.addEventListener('mouseover', function (e) {
      var slot = e.target.closest('.slot[data-app]');
      if (slot) showCard(slot);
    });
    grid.addEventListener('mouseleave', hideCard);
    grid.addEventListener('mouseout', function (e) {
      if (e.target.closest('.slot[data-app]') && !(e.relatedTarget && e.relatedTarget.closest && e.relatedTarget.closest('.slot[data-app]'))) hideCard();
    });
    grid.addEventListener('click', function (e) {
      var slot = e.target.closest('.slot[data-app]');
      if (slot) setTimeout(function () { if (!slot.disabled && slot.matches(':hover')) showCard(slot); }, 600);
    });
    window.addEventListener('scroll', hideCard, true);
  }

  var box = grid.closest('.keys-scroll');
  var wide = window.matchMedia('(min-width: 981px)');
  var queued = false;
  function hideUnderNames() {
    queued = false;
    var name = grid.querySelector('tbody th[scope=row]');
    if (!grid.tHead || !name) return;
    var edge = name.getBoundingClientRect().right;
    var heads = grid.tHead.rows[0].cells;
    for (var i = 1; i < heads.length; i++) {
      var under = wide.matches && box.scrollLeft > 0 && heads[i].getBoundingClientRect().left < edge;
      if (heads[i].classList.contains('under') === under) continue;
      heads[i].classList.toggle('under', under);
      grid.querySelectorAll('tbody tr[data-search]').forEach(function (row) {
        if (row.cells[i]) row.cells[i].classList.toggle('under', under);
      });
    }
  }
  if (box) box.addEventListener('scroll', function () {
    if (!queued) { queued = true; requestAnimationFrame(hideUnderNames); }
  }, { passive: true });

  var filter = document.getElementById('people-filter');
  if (!filter) return;
  var folded = Array.from(grid.tBodies).filter(function (body) { return body.hidden; });
  filter.addEventListener('input', function () {
    var words = filter.value.toLowerCase().trim();
    grid.querySelectorAll('tr[data-search]').forEach(function (row) {
      row.hidden = words !== '' && row.dataset.search.indexOf(words) < 0;
    });
    folded.forEach(function (body) { body.hidden = words === ''; });
  });
})();
