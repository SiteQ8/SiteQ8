// The torch. The wall is copied twice in daylight colours, and the copies are cut to an ellipse that follows the pointer, the keyboard or, on a phone, the walk.
(function () {
  'use strict';
  var calm = matchMedia('(prefers-reduced-motion: reduce)').matches;
  var narrow = matchMedia('(max-width: 860px)');
  var each = function (list, f) { [].forEach.call(list, f); };

  function torch(box) {
    var things = [].slice.call(box.children), at = { x: 0, y: 0 }, turn = 0;
    ['half', 'lit'].forEach(function (name) {
      var layer = document.createElement('div');
      layer.className = name; layer.setAttribute('aria-hidden', 'true'); layer.inert = true;
      things.forEach(function (t) {
        var c = t.cloneNode(true);
        if (c.tagName === 'H1') { var n = document.createElement('div'); n.className = 'name'; n.textContent = c.textContent; c = n; }
        layer.appendChild(c);
      });
      box.appendChild(layer);
    });
    function put(x, y) { at = { x: x, y: y }; box.style.setProperty('--x', x + 'px'); box.style.setProperty('--y', y + 'px'); }
    return {
      box: box, put: function (x, y) { cancelAnimationFrame(turn); put(x, y); },
      go: function (x, y, ms) {
        cancelAnimationFrame(turn);
        if (calm || !ms) return put(x, y);
        var from = at, start = performance.now();
        (function step(now) {
          var k = Math.min(1, (now - start) / ms), e = 1 - Math.pow(1 - k, 3);
          put(from.x + (x - from.x) * e, from.y + (y - from.y) * e);
          if (k < 1) turn = requestAnimationFrame(step);
        })(start);
      }
    };
  }
  function inside(box, e) { var q = box.getBoundingClientRect(); return [e.clientX - q.left, e.clientY - q.top]; }

  // the name of the tool, painted on the same wall
  var board = torch(document.querySelector('.board')), rtl = document.documentElement.dir === 'rtl';
  function home() { var q = board.box.getBoundingClientRect(); return [q.width * (rtl ? .56 : .44), q.height / 2]; }
  var h = home(); board.put(calm ? h[0] : h[0] * (rtl ? 1.6 : .3), h[1]); board.go(h[0], h[1], 1300);
  board.box.addEventListener('pointermove', function (e) { var p = inside(board.box, e); board.put(p[0], p[1]); });
  board.box.addEventListener('pointerleave', function () { var q = home(); board.go(q[0], q[1], 500); });

  // the market
  var wall = document.querySelector('.wall'), street = document.querySelector('.street');
  var doors = [].slice.call(wall.querySelectorAll('.door')), light = torch(wall);
  var twins = [].slice.call(wall.querySelectorAll('.half .door, .lit .door'));
  var words = document.getElementById('words').content.querySelectorAll('p');
  var now = 5, $ = function (id) { return document.getElementById(id); };
  var WORD = { l: 'look', p: 'pass', s: 'stop' };
  function middle(d) { var q = d.getBoundingClientRect(), w = wall.getBoundingClientRect(); return [q.left - w.left + q.width / 2, q.top - w.top + q.height * .44]; }
  function read(n) {
    var d = window.DOORS[n - 1], raw = d[2].some(function (l) { return l[0] === 'r'; }), out = document.createDocumentFragment();
    now = n;
    $('n').textContent = n; $('name').textContent = d[0]; $('what').textContent = words[n - 1].textContent; $('run').textContent = './kwt5h13ld.sh ' + d[1]; $('found').hidden = n !== 24;
    d[2].forEach(function (l) {
      var p = document.createElement('p'); p.className = l[0];
      if (WORD[l[0]]) { var b = document.createElement('b'); b.textContent = WORD[l[0]]; var t = document.createElement('span'); t.textContent = l[1]; p.appendChild(b); p.appendChild(t); } else p.textContent = l[1];
      out.appendChild(p);
    });
    $('wrote').className = raw ? 'wrote raw' : 'wrote'; $('wrote').replaceChildren(out); $('wrote').scrollLeft = 0;
    each(doors.concat(twins), function (b) { b.classList.toggle('on', +b.getAttribute('data-n') === n); });
    doors.forEach(function (b) { b.setAttribute('aria-pressed', String(+b.getAttribute('data-n') === n)); });
  }
  function show(n, ms) { var m = middle(doors[n - 1]); light.go(m[0], m[1], ms); }
  function walkTo(n) {                          // on a phone the shop comes to the torch
    var q = doors[n - 1].getBoundingClientRect(), s = street.getBoundingClientRect();
    street.scrollBy({ left: q.left + q.width / 2 - s.left - s.width / 2, behavior: calm ? 'auto' : 'smooth' });
  }
  function choose(n) { read(n); if (narrow.matches) walkTo(n); else show(n, 320); }
  doors.forEach(function (b, i) {
    b.addEventListener('click', function () { choose(i + 1); });
    b.addEventListener('focus', function () { if (b.matches(':focus-visible')) { if (narrow.matches) walkTo(i + 1); else show(i + 1, 220); } });
  });
  wall.addEventListener('pointermove', function (e) { if (narrow.matches || e.pointerType === 'touch') return; var p = inside(wall, e); light.put(p[0], p[1]); });
  wall.addEventListener('pointerleave', function (e) { if (!narrow.matches && e.pointerType !== 'touch') show(now, 420); });
  var rest = 0;
  function passBy() {
    if (!narrow.matches) return;
    var s = street.getBoundingClientRect(), w = wall.getBoundingClientRect(), mid = s.left + s.width / 2, best = now, far = 1e9;
    doors.forEach(function (d, i) { var q = d.getBoundingClientRect(), k = Math.abs(q.left + q.width / 2 - mid); if (k < far) { far = k; best = i + 1; } });
    light.put(mid - w.left, middle(doors[0])[1]);
    clearTimeout(rest); rest = setTimeout(function () { if (best !== now) read(best); }, 90);
  }
  street.addEventListener('scroll', passBy, { passive: true });
  each(document.querySelectorAll('.go'), function (a) { a.addEventListener('click', function () { choose(+a.getAttribute('data-n')); }); });
  function settle() { if (narrow.matches) { var q = doors[now - 1].getBoundingClientRect(), s = street.getBoundingClientRect(); street.scrollLeft += q.left + q.width / 2 - s.left - s.width / 2; passBy(); } else show(now, 0); var b = home(); board.put(b[0], b[1]); }
  read(now); show(now, 0); addEventListener('resize', settle); if (narrow.matches) settle();
  if (document.fonts && document.fonts.ready) document.fonts.ready.then(function () { if (narrow.matches) settle(); else show(now, 0); });
})();
