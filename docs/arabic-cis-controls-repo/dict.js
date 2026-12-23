// The dictionary: a word typed in either language is looked for in the names first and in the meanings after them. A ribbon in each half comes down at it.
(function () {
  'use strict';
  var box = document.getElementById('dict'), say = box.dataset, q = document.getElementById('q'), found = document.getElementById('found'), next = document.getElementById('next');
  var calm = matchMedia('(prefers-reduced-motion: reduce)').matches, halves = [].slice.call(box.querySelectorAll('.half')), now = -1, hits = [], at = 0;
  function plain(s) { return s.toLowerCase().replace(/[\u064b-\u0652\u0640]/g, '').replace(/[أإآ]/g, 'ا').replace(/ة/g, 'ه').replace(/ى/g, 'ي').replace(/\s+/g, ' ').trim(); }
  function bare(w) { return w.replace(/^(وال|بال|كال|فال|ال)(?=..)/, '').replace(/^لل(?=..)/, ''); }
  var full = box.querySelector('.half.full'), words = [];
  [].forEach.call(full.querySelectorAll('.e'), function (n) {
    var i = +n.getAttribute('data-n'), names = [n.querySelector('dfn').textContent, n.querySelector('i').textContent].map(plain), all = plain(n.textContent);
    words[i] = { n: i, names: names, parts: names.join(' ').split(/[^a-z0-9\u0600-\u06ff]+/).map(bare), all: all };
  });
  // the closest first: the whole name, its beginning, one of its words, a piece of it, and last the meaning
  function rank(w, k, b) {
    if (w.names.some(function (n) { return n === k || bare(n) === b; })) return 0;
    if (w.names.some(function (n) { return n.indexOf(k) === 0 || bare(n).indexOf(b) === 0; })) return 1;
    if (w.parts.some(function (p) { return p.indexOf(b) === 0; })) return 2;
    if (w.names.some(function (n) { return n.indexOf(k) >= 0; })) return 3;
    return k.length > 2 && w.all.indexOf(k) >= 0 ? 4 : 9;
  }
  function lay(half, e) {
    var r = half.querySelector('.ribbon'); if (!e || !half.offsetParent) { r.style.height = '0px'; return; }
    var sheet = half.querySelector('.roll') || half, h = sheet.getBoundingClientRect(), q = e.getBoundingClientRect(), right = getComputedStyle(half).direction === 'rtl';
    r.style.transform = 'translateX(' + Math.round((right ? q.right - h.left + 5 : q.left - h.left - 19)) + 'px)';
    r.style.height = Math.round(q.top - h.top + sheet.scrollTop + 38) + 'px';
    if (sheet !== half) slide(sheet.scrollTop, Math.max(0, q.top - h.top + sheet.scrollTop - sheet.clientHeight * .3), function (y) { sheet.scrollTop = y; }, 'roll');
  }
  var turns = {};
  function slide(from, to, put, name) {
    cancelAnimationFrame(turns[name]); if (calm || Math.abs(to - from) < 2) return put(to); var start = performance.now();
    (function step(t) { var k = Math.min(1, (t - start) / 480), s = 1 - Math.pow(1 - k, 3); put(from + (to - from) * s); if (k < 1) turns[name] = requestAnimationFrame(step); })(start);
  }
  function bring(e) {                                         // under the bar, and only when it is out of sight
    var bar = box.querySelector('.bar').offsetHeight, r = e.getBoundingClientRect(); if (r.top > bar + 24 && r.bottom < innerHeight - 24) return;
    slide(scrollY, Math.max(0, scrollY + r.top - bar - (innerHeight - bar) * .3), function (y) { scrollTo(0, y); }, 'page');
  }
  function show(n, move) {
    now = n;
    halves.forEach(function (half) {
      var e = null; [].forEach.call(half.querySelectorAll('.e'), function (x) { var on = +x.getAttribute('data-n') === n; x.classList.toggle('on', on); if (on) e = x; });
      lay(half, e);
    });
    if (move && n >= 0) bring(full.querySelector('.e.on'));
  }
  function look() {
    var k = plain(q.value), b = bare(k); at = 0;
    hits = k ? words.map(function (w) { return [rank(w, k, b), w.n]; }).filter(function (x) { return x[0] < 9; }).sort(function (x, y) { return x[0] - y[0] || x[1] - y[1]; }) : [];
    if (hits.length && hits[0][0] < 4) hits = hits.filter(function (x) { return x[0] < 4; });
    tell(); if (hits.length) show(hits[0][1], true); else if (k) show(-1);
  }
  function tell() { found.textContent = hits.length > 1 ? (at + 1) + ' ' + say.of + ' ' + hits.length : q.value.trim() && !hits.length ? say.none : ''; next.hidden = hits.length < 2; q.form.className = /[\u0600-\u06ff]/.test(q.value) ? 'rtl' : ''; }     // the count and the button stand at the end of what was typed
  var wait = 0;                                               // it looks when the hand rests, so the page does not run after every letter
  q.addEventListener('input', function () { clearTimeout(wait); wait = setTimeout(function () { wait = 0; look(); }, 260); });
  q.form.addEventListener('submit', function (e) { e.preventDefault(); if (wait) { clearTimeout(wait); wait = 0; look(); } else if (hits.length > 1) { at = (at + 1) % hits.length; tell(); show(hits[at][1], true); } });
  [].forEach.call(box.querySelectorAll('.e'), function (x) { x.addEventListener('click', function () { show(+x.getAttribute('data-n')); }); });
  [].forEach.call(box.querySelectorAll('.thumbs a'), function (a) {
    a.addEventListener('click', function (e) { var c = document.getElementById(a.getAttribute('href').slice(1)), x = c.nextElementSibling; e.preventDefault(); show(+x.getAttribute('data-n'), true); bring(full.contains(x) ? x : full.querySelector('.e.on')); });
  });
  function again() { if (now >= 0) halves.forEach(function (h) { lay(h, h.querySelector('.e.on')); }); }
  addEventListener('resize', again); if (document.fonts && document.fonts.ready) document.fonts.ready.then(again);
  show(words.findIndex(function (w) { return w.names.indexOf('allowlist') >= 0; }));      // the example of the text above it
})();
