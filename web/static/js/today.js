(function () {
  function clear() {
    document.querySelectorAll('.dial-wrap.active').forEach(function (wrap) {
      wrap.classList.remove('active');
      wrap.querySelectorAll('.ring.now').forEach(function (ring) { ring.classList.remove('now'); });
      wrap.querySelectorAll('.hour').forEach(function (info) { info.hidden = true; });
    });
  }

  function show(hit) {
    var wrap = hit.closest('.dial-wrap');
    clear();
    wrap.classList.add('active');
    wrap.querySelector('[data-ring="' + hit.dataset.hour + '"]').classList.add('now');
    wrap.querySelector('[data-info="' + hit.dataset.hour + '"]').hidden = false;
  }

  function react(e) {
    var hit = e.target.closest && e.target.closest('.hit');
    if (hit) show(hit);
    else if (!e.target.closest || !e.target.closest('.hour')) clear();
  }

  document.addEventListener('pointerover', function (e) {
    if (e.pointerType !== 'mouse') return;
    var hit = e.target.closest('.hit');
    if (hit) show(hit);
    else if (!e.target.closest('.dial-wrap')) clear();
  });
  document.documentElement.addEventListener('pointerleave', clear);
  document.addEventListener('click', react);
  document.addEventListener('focusin', react);
  document.addEventListener('keydown', function (e) {
    if (e.key === 'Escape') clear();
  });
})();
