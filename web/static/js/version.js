(function () {
  var page = document.getElementById('version');
  var state = document.getElementById('version-state');
  var notes = document.getElementById('version-notes');
  var safe = /^https:\/\//;

  function inline(parent, text) {
    text.split(/(\*\*[^*]+\*\*|`[^`]+`|\[[^\]]+\]\([^)\s]+\))/).forEach(function (part) {
      var link = part.match(/^\[([^\]]+)\]\(([^)\s]+)\)$/);
      var el;
      if (/^\*\*[^*]+\*\*$/.test(part)) {
        el = document.createElement('strong');
        el.textContent = part.slice(2, -2);
      } else if (/^`[^`]+`$/.test(part)) {
        el = document.createElement('code');
        el.textContent = part.slice(1, -1);
      } else if (link && safe.test(link[2])) {
        el = document.createElement('a');
        el.textContent = link[1];
        el.href = link[2];
        el.target = '_blank';
        el.rel = 'noopener';
      } else {
        el = document.createTextNode(link ? link[1] : part);
      }
      parent.appendChild(el);
    });
  }

  function add(tag, text, parent) {
    var el = document.createElement(tag);
    inline(el, text);
    (parent || notes).appendChild(el);
    return el;
  }

  function show(body) {
    var list = null;
    body.split(/\r?\n/).forEach(function (line) {
      var head = line.match(/^#{1,4} (.+)$/);
      var item = line.match(/^\s*[-*] (.+)$/);
      if (item) {
        list = list || notes.appendChild(document.createElement('ul'));
        add('li', item[1], list);
        return;
      }
      list = null;
      if (head) add(/^# /.test(line) ? 'h2' : 'h3', head[1]);
      else if (line.trim() && !/^-{3,}$/.test(line.trim())) add('p', line.trim());
    });
  }

  fetch(page.dataset.check).then(function (res) {
    if (!res.ok) throw new Error();
    return res.json();
  }).then(function (d) {
    if (d.url && safe.test(d.url)) document.getElementById('version-link').href = d.url;
    if (!d.latest) state.textContent = /dev/.test(d.current) ? 'This is a development build.' : 'GitHub could not be reached.';
    else if (d.has_update) state.textContent = 'Version ' + d.latest + ' is available.';
    else state.textContent = 'You have the newest version.';
    if (d.body) show(d.body);
  }).catch(function () {
    state.textContent = 'GitHub could not be reached.';
  });
})();
