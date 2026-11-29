var GKDialog = (function () {
  var SLIDE_MS = 320;
  var DOCK_QUERY = '(min-width: 1440px)';
  var docked = null;

  function isPanel(dialog) {
    return dialog.classList.contains('panel');
  }

  function dockFits() {
    return window.matchMedia(DOCK_QUERY).matches;
  }

  function flushPendingStyles(el) {
    return el.getBoundingClientRect().height;
  }

  function onDockedKeydown(e) {
    if (e.key === 'Escape' && docked) {
      e.preventDefault();
      close(docked);
    }
  }

  function open(dialog) {
    if (!dialog || dialog.open) return;
    if (docked && docked !== dialog) close(docked);
    if (isPanel(dialog) && dockFits()) {
      docked = dialog;
      dialog.show();
      document.documentElement.classList.add('gk-panel-docked');
      document.addEventListener('keydown', onDockedKeydown);
    } else {
      dialog.showModal();
    }
    if (!isPanel(dialog)) return;
    flushPendingStyles(dialog);
    dialog.classList.add('in');
  }

  function close(dialog) {
    if (!dialog || !dialog.open) return;
    if (!isPanel(dialog)) {
      dialog.close();
      return;
    }
    dialog.classList.remove('in');
    if (docked === dialog) {
      document.documentElement.classList.remove('gk-panel-docked');
      document.removeEventListener('keydown', onDockedKeydown);
      docked = null;
    }
    var finish = function () {
      dialog.removeEventListener('transitionend', onEnd);
      if (dialog.open) dialog.close();
    };
    var onEnd = function (e) {
      if (e.target === dialog && e.propertyName === 'transform') finish();
    };
    dialog.addEventListener('transitionend', onEnd);
    setTimeout(finish, SLIDE_MS);
  }

  return { open: open, close: close };
})();

document.addEventListener('DOMContentLoaded', function () {
  document.querySelectorAll('[data-open-dialog]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      GKDialog.open(document.getElementById(btn.dataset.openDialog));
    });
  });

  function openFromHash() {
    var el = location.hash.length > 1 && document.getElementById(location.hash.slice(1));
    if (el && el.tagName === 'DIALOG') GKDialog.open(el);
  }
  openFromHash();
  window.addEventListener('hashchange', openFromHash);

  document.querySelectorAll('[data-close-dialog]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      GKDialog.close(btn.closest('dialog'));
    });
  });

  document.querySelectorAll('dialog').forEach(function (dialog) {
    dialog.addEventListener('click', function (e) {
      if (e.target === dialog) GKDialog.close(dialog);
    });
    dialog.addEventListener('cancel', function (e) {
      if (dialog.classList.contains('panel')) {
        e.preventDefault();
        GKDialog.close(dialog);
      }
    });
  });

  document.querySelectorAll('[data-copy]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var text = btn.dataset.copy;
      try {
        navigator.clipboard.writeText(text).then(function () {
          GK.toast({ kind: 'ok', title: 'Copied', body: text.length > 48 ? text.slice(0, 48) + '…' : text });
          btn.setAttribute('data-copied', '1');
          setTimeout(function () { btn.removeAttribute('data-copied'); }, 1400);
        });
      } catch (e) {}
    });
  });
});

var GK = (function () {
  var stack = null;

  function getStack() {
    if (!stack) {
      stack = document.getElementById('toast-stack');
      if (!stack) {
        stack = document.createElement('div');
        stack.className = 'toast-stack';
        stack.id = 'toast-stack';
        document.body.appendChild(stack);
      }
    }
    return stack;
  }

  function toast(opts) {
    var s = getStack();
    var el = document.createElement('div');
    el.className = 'toast ' + (opts.kind || 'info');

    var iconPaths = {
      ok: 'M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20zm-1 14l-4-4 1.5-1.5L11 13l5-5L17.5 9.5z',
      err: 'M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20zm-4 6 8 8m0-8-8 8',
      warn: 'M12 2L1 21h22zM12 9v5M12 18v.5',
      info: 'M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20zm0 9v6M12 7v.5'
    };
    var iconName = opts.kind === 'ok' ? 'ok' : opts.kind === 'err' ? 'err' : opts.kind === 'warn' ? 'warn' : 'info';

    var body = '<svg class="ic" viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="' + iconPaths[iconName] + '"/></svg>';
    body += '<div style="flex:1;min-width:0"><b>' + escHtml(opts.title || '') + '</b>';
    if (opts.body) body += '<p>' + escHtml(opts.body) + '</p>';
    body += '</div>';
    body += '<button class="x" aria-label="Dismiss"><svg viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2"><path d="M6 6l12 12M18 6L6 18"/></svg></button>';

    el.innerHTML = body;
    s.appendChild(el);
    el.querySelector('.x').addEventListener('click', function () { dismiss(el); });
    var dur = opts.duration !== undefined ? opts.duration : 3600;
    if (dur > 0) setTimeout(function () { dismiss(el); }, dur);
  }

  function dismiss(el) {
    el.style.opacity = '0';
    el.style.transform = 'translateX(12px)';
    setTimeout(function () { el.parentNode && el.parentNode.removeChild(el); }, 200);
  }

  function escHtml(s) {
    return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  }

  return { toast: toast };
})();

(function () {
  var ADMIN_BASE = window.GK_ADMIN_BASE || '';

  function esc(s) {
    return String(s == null ? '' : s)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }
  var open = false;
  var sel = 0;
  var allItems = [];
  var debounceTimer = null;

  var navCommands = [
    { group: 'Go to', icon: 'dashboard', label: 'Today', href: ADMIN_BASE + '/' },
    { group: 'Go to', icon: 'users', label: 'People', href: ADMIN_BASE + '/users' },
    { group: 'Go to', icon: 'groups', label: 'Groups', href: ADMIN_BASE + '/groups' },
    { group: 'Go to', icon: 'invites', label: 'Invites', href: ADMIN_BASE + '/invites' },
    { group: 'Go to', icon: 'clients', label: 'Apps', href: ADMIN_BASE + '/apps' },
    { group: 'Go to', icon: 'integrations', label: 'Setup guides', href: ADMIN_BASE + '/integrations' },
    { group: 'Go to', icon: 'policies', label: 'Rules', href: ADMIN_BASE + '/policies' },
    { group: 'Go to', icon: 'audit', label: 'Log', href: ADMIN_BASE + '/audit' },
    { group: 'Go to', icon: 'settings', label: 'System', href: ADMIN_BASE + '/settings' },
    { group: 'Go to', icon: 'settings', label: 'Email', href: ADMIN_BASE + '/settings/email' },
    { group: 'Go to', icon: 'settings', label: 'Sign-up', href: ADMIN_BASE + '/settings/signup' },
    { group: 'Go to', icon: 'settings', label: 'Passwords', href: ADMIN_BASE + '/settings/passwords' },
    { group: 'Go to', icon: 'settings', label: 'Sessions', href: ADMIN_BASE + '/settings/sessions' },
    { group: 'Go to', icon: 'settings', label: 'Look', href: ADMIN_BASE + '/settings/look' },
    { group: 'Go to', icon: 'settings', label: 'Allowed redirects', href: ADMIN_BASE + '/settings/redirects' },
    { group: 'Go to', icon: 'settings', label: 'Signing key', href: ADMIN_BASE + '/settings/key' },
    { group: 'Go to', icon: 'social', label: 'Social login', href: ADMIN_BASE + '/social' },
    { group: 'Go to', icon: 'webhooks', label: 'Notifications', href: ADMIN_BASE + '/webhooks' },
    { group: 'Go to', icon: 'backups', label: 'Backups', href: ADMIN_BASE + '/backups' },
    { group: 'Go to', icon: 'admins', label: 'Admins', href: ADMIN_BASE + '/admins' },
    { group: 'Go to', icon: 'profile', label: 'My account', href: ADMIN_BASE + '/profile' },
    { group: 'Add', icon: 'plus', label: 'Add a person', href: ADMIN_BASE + '/users/new' },
    { group: 'Add', icon: 'plus', label: 'Add an app', href: ADMIN_BASE + '/apps/new' },
    { group: 'Add', icon: 'plus', label: 'New rule', href: ADMIN_BASE + '/policies#new-policy-dialog' },
    { group: 'Add', icon: 'plus', label: 'New group', href: ADMIN_BASE + '/groups#new-group-dialog' },
    { group: 'Add', icon: 'plus', label: 'New invite', href: ADMIN_BASE + '/invites#new-invite-dialog' },
  ];

  var iconPaths = {
    dashboard:    'M3 3h7v9H3zM14 3h7v5h-7zM14 12h7v9h-7zM3 16h7v5H3z',
    users:        'M16 14a4 4 0 1 0 0-8 4 4 0 0 0 0 8zm-8 0a4 4 0 1 0 0-8 4 4 0 0 0 0 8zm0 2c-3 0-7 1.5-7 5v1h10v-1c0-1.5.7-2.7 1.8-3.6C12 16.6 10.4 16 8 16zm8 0c-.6 0-1.2 0-1.7.1 1.8 1.2 2.7 2.9 2.7 4.9V22h6v-1c0-3.5-4-5-7-5z',
    clients:      'M4 7h16v10H4zM4 7l8 6 8-6M4 4h16',
    policies:     'M12 2 4 5v7c0 5 3.5 9 8 10 4.5-1 8-5 8-10V5z',
    audit:        'M8 4h9l4 4v12a1 1 0 0 1-1 1H8a1 1 0 0 1-1-1V5a1 1 0 0 1 1-1zm8 0v5h5M9 13h7M9 17h5',
    integrations: 'M10 13a5 5 0 0 0 7 0l3-3a5 5 0 0 0-7-7l-1 1M14 11a5 5 0 0 0-7 0l-3 3a5 5 0 0 0 7 7l1-1',
    social:       'M18 5a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM6 12a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM18 19a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM8.59 13.51l6.83 3.98M15.41 6.51l-6.82 3.98',
    webhooks:     'M18 8a6 6 0 0 0-6-6M6 8a6 6 0 0 1 6-6m0 0v4M9 21h6M12 17v4M5 8H3a1 1 0 0 0-1 1v3a1 1 0 0 0 1 1h18a1 1 0 0 0 1-1V9a1 1 0 0 0-1-1h-2',
    settings:     'M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6z',
    groups:        'M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2M9 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM23 21v-2a4 4 0 0 0-3-3.87M16 3.13a4 4 0 0 1 0 7.75',
    invites:       'M3 8l7.89 5.26a2 2 0 0 0 2.22 0L21 8M5 19h14a2 2 0 0 0 2-2V7a2 2 0 0 0-2-2H5a2 2 0 0 0-2 2v10a2 2 0 0 0 2 2zM16 3l3 3-3 3M19 6h-5',
    notifications: 'M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9M13.73 21a2 2 0 0 1-3.46 0',
    backups:       'M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4M7 10l5 5 5-5M12 15V3',
    admins:        'M12 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8zm-8 9c0-4 4-6 8-6s8 2 8 6v1H4zM19 8v6M22 11h-6',
    profile:       'M12 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8zm-8 9c0-4 4-6 8-6s8 2 8 6v1H4z',
    plus:         'M12 5v14M5 12h14',
    user:         'M12 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8zm-8 9c0-4 4-6 8-6s8 2 8 6v1H4z',
    arrow_r:      'M5 12h14M13 6l6 6-6 6',
  };

  function iconSvg(name) {
    var d = iconPaths[name] || iconPaths.arrow_r;
    return '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="' + d + '"/></svg>';
  }

  function renderList() {
    var list = document.querySelector('.cmdk-list');
    if (!list) return;
    if (!allItems.length) {
      list.innerHTML = '<div style="padding:20px;color:var(--tx-3);font-size:12.5px">No results.</div>';
      return;
    }
    var groups = [];
    allItems.forEach(function (c, i) {
      var last = groups[groups.length - 1];
      if (last && last.name === (c.group || '')) last.items.push({ c: c, i: i });
      else groups.push({ name: c.group || '', items: [{ c: c, i: i }] });
    });
    list.innerHTML = groups.map(function (g) {
      return (g.name ? '<div class="cmdk-group-label">' + esc(g.name) + '</div>' : '') +
        g.items.map(function (x) {
          var sub = x.c.sub ? '<span style="color:var(--tx-3);font-size:11px;margin-left:6px;font-family:var(--font-mono)">' + esc(x.c.sub) + '</span>' : '';
          return '<div class="cmdk-item' + (x.i === sel ? ' on' : '') + '" data-idx="' + x.i + '">' +
            iconSvg(x.c.icon) + '<span>' + esc(x.c.label) + '</span>' + sub + '</div>';
        }).join('');
    }).join('');
    list.querySelectorAll('.cmdk-item').forEach(function (el) {
      el.addEventListener('mouseenter', function () {
        sel = parseInt(el.dataset.idx);
        list.querySelectorAll('.cmdk-item').forEach(function (e) { e.classList.toggle('on', e === el); });
      });
      el.addEventListener('click', function () { run(allItems[parseInt(el.dataset.idx)]); });
    });
    var active = list.querySelector('.cmdk-item.on');
    if (active) active.scrollIntoView({ block: 'nearest' });
  }

  function setLoading() {
    var list = document.querySelector('.cmdk-list');
    if (list) list.innerHTML = '<div style="padding:20px;color:var(--tx-3);font-size:12.5px">Searching…</div>';
  }

  function search(q) {
    var k = q.trim().toLowerCase();
    if (!k) {
      allItems = navCommands.slice();
      sel = 0;
      renderList();
      return;
    }

    var localMatches = navCommands.filter(function (c) {
      return (c.label + ' ' + (c.group || '')).toLowerCase().indexOf(k) !== -1;
    });

    setLoading();
    clearTimeout(debounceTimer);
    debounceTimer = setTimeout(function () {
      fetch(ADMIN_BASE + '/api/search?q=' + encodeURIComponent(q))
        .then(function (r) { return r.json(); })
        .then(function (data) {
          var serverResults = (data || []).map(function (r) {
            return { group: 'Results', icon: r.icon, label: r.label, sub: r.sub, href: r.url };
          });
          allItems = serverResults.concat(localMatches.map(function(c) { return Object.assign({}, c, {group: 'Pages'}); }));
          sel = 0;
          renderList();
        })
        .catch(function () {
          allItems = localMatches;
          sel = 0;
          renderList();
        });
    }, 180);
  }

  function run(c) {
    if (c && c.href) window.location.href = c.href;
    closeCmd();
  }

  function openCmd() {
    var scrim = document.getElementById('cmdk-scrim');
    if (!scrim) return;
    open = true;
    scrim.style.display = 'flex';
    var inp = scrim.querySelector('.cmdk-input');
    if (inp) { inp.value = ''; inp.focus(); }
    allItems = navCommands.slice();
    sel = 0;
    renderList();
  }

  function closeCmd() {
    var scrim = document.getElementById('cmdk-scrim');
    if (scrim) scrim.style.display = 'none';
    open = false;
  }

  document.addEventListener('DOMContentLoaded', function () {
    var trigger = document.getElementById('search-trigger');
    if (trigger) trigger.addEventListener('click', openCmd);

    var scrim = document.getElementById('cmdk-scrim');
    if (scrim) {
      scrim.addEventListener('click', function (e) { if (e.target === scrim) closeCmd(); });
      var inp = scrim.querySelector('.cmdk-input');
      if (inp) inp.addEventListener('input', function () { search(inp.value); });
    }

    var gSeq = '';
    var gTimer = null;
    window.addEventListener('keydown', function (e) {
      var inInput = e.target.tagName === 'INPUT' || e.target.tagName === 'TEXTAREA' || e.target.isContentEditable;
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        open ? closeCmd() : openCmd();
        return;
      }
      if (open) {
        if (e.key === 'Escape') { e.preventDefault(); closeCmd(); return; }
        if (e.key === 'ArrowDown') { e.preventDefault(); sel = Math.min(sel + 1, allItems.length - 1); renderList(); return; }
        if (e.key === 'ArrowUp') { e.preventDefault(); sel = Math.max(sel - 1, 0); renderList(); return; }
        if (e.key === 'Enter') { e.preventDefault(); run(allItems[sel]); return; }
        return;
      }
      if (inInput) return;
      if (e.key === '/') { e.preventDefault(); openCmd(); return; }
      gSeq += e.key;
      clearTimeout(gTimer);
      gTimer = setTimeout(function () { gSeq = ''; }, 700);
      var navMap = { 'gd': ADMIN_BASE + '/', 'gu': ADMIN_BASE + '/users', 'gc': ADMIN_BASE + '/apps', 'ga': ADMIN_BASE + '/audit', 'gs': ADMIN_BASE + '/settings', 'gp': ADMIN_BASE + '/profile' };
      if (navMap[gSeq]) { window.location.href = navMap[gSeq]; gSeq = ''; }
    });
  });
})();
