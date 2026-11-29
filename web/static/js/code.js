document.querySelectorAll('.code-input').forEach(function (box) {
  var input = box.querySelector('input'), cells = box.querySelectorAll('i');
  function draw() {
    var value = input.value.replace(/\D/g, '').slice(0, 6);
    if (value !== input.value) input.value = value;
    cells.forEach(function (cell, i) {
      cell.textContent = value[i] || '';
      cell.classList.toggle('on', i < value.length);
      cell.classList.toggle('next', i === value.length && document.activeElement === input);
    });
  }
  box.classList.add('ready');
  input.removeAttribute('maxlength');
  ['input', 'focus', 'blur'].forEach(function (event) { input.addEventListener(event, draw); });
  draw();
});
