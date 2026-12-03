(function () {
  'use strict';
  var $ = function (s, r) { return (r || document).querySelector(s); };
  var $$ = function (s, r) { return Array.prototype.slice.call((r || document).querySelectorAll(s)); };

  // ---- show times in the viewer's own time zone (server renders UTC as a fallback)
  function fmtTimes() {
    $$('time.ts').forEach(function (el) {
      var d = new Date(el.getAttribute('datetime'));
      if (isNaN(d)) { return; }
      var mode = el.getAttribute('data-mode') || 'short', now = new Date(), s;
      if (mode === 'long') {
        s = d.toLocaleString([], { weekday: 'short', month: 'short', day: 'numeric', year: 'numeric', hour: 'numeric', minute: '2-digit' });
      } else if (mode === 'clock') {
        s = d.toLocaleTimeString([], { hour: 'numeric', minute: '2-digit', second: '2-digit' });
      } else if (d.toDateString() === now.toDateString()) {
        s = d.toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' });          // today: time
      } else if (now >= d && now - d < 6 * 24 * 3600 * 1000) {
        s = d.toLocaleDateString([], { weekday: 'short' }) + ' ' +                       // this week: day
          d.toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' });
      } else if (d.getFullYear() === now.getFullYear()) {
        s = d.toLocaleDateString([], { month: 'numeric', day: 'numeric' });            // older: date
      } else {
        s = d.toLocaleDateString([], { year: 'numeric', month: 'numeric', day: 'numeric' });
      }
      el.textContent = s;
      el.title = d.toString();
    });
  }
  fmtTimes();

  // ---- light / dark mode toggle (theme.js applies the saved choice before paint)
  var themeBtn = $('#theme-toggle');
  if (themeBtn) {
    themeBtn.addEventListener('click', function () {
      var next = document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
      document.documentElement.setAttribute('data-theme', next);
      try { localStorage.setItem('sm-theme', next); } catch (e) { /* storage blocked */ }
    });
  }

  // ---- search box + All / Active / Revoked tabs filter the message list
  var filter = $('#filter'), status = 'all';
  var applyFilter = function () {
    var q = filter ? filter.value.trim().toLowerCase() : '';
    $$('.mail-list li[data-text]').forEach(function (li) {
      var okText = !q || li.getAttribute('data-text').indexOf(q) !== -1;
      var okStatus = status === 'all' || (' ' + (li.getAttribute('data-status') || '') + ' ').indexOf(' ' + status + ' ') !== -1;
      li.hidden = !(okText && okStatus);
    });
  };
  if (filter) { filter.addEventListener('input', applyFilter); }
  $$('.tab[data-status]').forEach(function (tab) {
    tab.addEventListener('click', function () {
      status = tab.getAttribute('data-status');
      $$('.tab[data-status]').forEach(function (t) { t.setAttribute('aria-pressed', t === tab ? 'true' : 'false'); });
      applyFilter();
    });
  });

  // ---- 6-digit code box: digits only, submits itself on the 6th digit
  $$('input.code-input').forEach(function (inp) {
    inp.addEventListener('input', function () {
      inp.value = inp.value.replace(/\D/g, '').slice(0, 6);
      var form = inp.form;
      if (inp.value.length === 6 && form && !form.getAttribute('data-sent')) {
        form.setAttribute('data-sent', '1');
        if (form.requestSubmit) { form.requestSubmit(); } else { form.submit(); }
      }
    });
    if (window.matchMedia && window.matchMedia('(min-width: 768px)').matches) { inp.focus({ preventScroll: true }); }
  });

  // ---- confirm dangerous actions
  $$('form[data-confirm]').forEach(function (f) {
    f.addEventListener('submit', function (e) { if (!window.confirm(f.getAttribute('data-confirm'))) { e.preventDefault(); } });
  });

  // ---- one-click demo sign-in
  $$('button[data-fill-email]').forEach(function (b) {
    b.addEventListener('click', function () {
      var f = b.closest('.auth-card').querySelector('form');
      $('#email', f).value = b.getAttribute('data-fill-email');
      $('#password', f).value = b.getAttribute('data-fill-pass');
      f.submit();
    });
  });

  // ---- open the demo phone in a small window
  $$('a[data-popup]').forEach(function (a) {
    a.addEventListener('click', function (e) {
      var wh = (a.getAttribute('data-popup') || '380,780').split(',');
      var w = window.open(a.href, a.target || 'demo-phone', 'popup=yes,width=' + wh[0] + ',height=' + wh[1]);
      if (w) { e.preventDefault(); w.focus(); }
    });
  });

  // ---- account menu closes when clicking elsewhere
  document.addEventListener('click', function (e) {
    $$('details.acct[open]').forEach(function (d) { if (!d.contains(e.target)) { d.removeAttribute('open'); } });
  });

  // ---- toasts fade out
  var toasts = $('.toasts');
  if (toasts) { setTimeout(function () { toasts.hidden = true; }, 7000); }

  // ---- security log filter chips
  $$('.fchip[data-group]').forEach(function (chip) {
    chip.addEventListener('click', function () {
      var g = chip.getAttribute('data-group');
      $$('.fchip[data-group]').forEach(function (c) { c.setAttribute('aria-pressed', c === chip ? 'true' : 'false'); });
      $$('tr[data-group]').forEach(function (tr) { tr.hidden = g !== 'all' && tr.getAttribute('data-group') !== g; });
    });
  });

  // ---- demo phone: live code + 30 s countdown ring
  var phone = $('#phone');
  if (phone) {
    var url = phone.getAttribute('data-url'), expires = 0, CIRC = 163.36, fetching = false;
    var codeEl = $('#ph-code'), arc = $('#ph-arc'), secEl = $('#ph-sec'), clock = $('#ph-clock');
    var load = function () {
      if (fetching) { return; }
      fetching = true;
      fetch(url, { cache: 'no-store' }).then(function (r) { return r.json(); }).then(function (j) {
        codeEl.textContent = j.code.slice(0, 3) + ' ' + j.code.slice(3);
        expires = Date.now() + j.remaining * 1000;
      }).catch(function () { codeEl.textContent = '--- ---'; }).then(function () { fetching = false; });
    };
    var tick = function () {
      var left = Math.max(0, (expires - Date.now()) / 1000);
      arc.setAttribute('stroke-dashoffset', String(CIRC * (1 - left / 30)));
      secEl.textContent = String(Math.ceil(left));
      phone.classList.toggle('ph-low', left <= 5);
      clock.textContent = new Date().toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' });
      if (left <= 0) { load(); }
    };
    load(); tick(); setInterval(tick, 250);
  }
})();
