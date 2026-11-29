document.addEventListener('click', function (e) {
  var open = e.target.closest('[data-open-dialog]');
  if (open) document.getElementById(open.dataset.openDialog).showModal();
  var close = e.target.closest('[data-close-dialog]');
  if (close) close.closest('dialog').close();
  if (e.target.tagName === 'DIALOG') e.target.close();
});
