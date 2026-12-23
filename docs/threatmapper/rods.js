// Lifts a rod and lays the row again. The arithmetic is that of calculate_risk_score in the tool: 3 for a service, 5 for a flaw, 1 when more than five ports are open and 2 when more than ten.
(function () {
  'use strict';
  var floor = document.querySelector('.floor'); if (!floor) return;
  var list = floor.querySelector('ol'), say = JSON.parse(floor.getAttribute('data-say')), told = document.querySelector('.told span'), back = document.querySelector('.back'), all = document.querySelector('.all');
  var first = Array.prototype.map.call(list.children, function (h) { return { el: h, html: h.innerHTML, ports: +h.getAttribute('data-ports') }; });
  var calm = window.matchMedia && matchMedia('(prefers-reduced-motion: reduce)').matches;
  function level(n) { var l = say.limits; return n >= l[0] ? 'CRITICAL' : n >= l[1] ? 'HIGH' : n >= l[2] ? 'MEDIUM' : 'LOW'; }
  function points(h) { var n = 0; Array.prototype.forEach.call(h.querySelectorAll('.rod'), function (r) { n += +r.getAttribute('data-n'); }); return n; }
  function places() { var m = []; Array.prototype.forEach.call(list.querySelectorAll('.host,.rod'), function (n) { m.push([n, n.getBoundingClientRect()]); }); return m; }
  // every machine and every rod that is still there slides from where it was to where it is
  function slide(was) {
    if (calm || !list.animate) return;
    was.forEach(function (w) {
      var n = w[0]; if (!n.isConnected) return; var now = n.getBoundingClientRect(), dx = w[1].left - now.left, dy = w[1].top - now.top;
      if (n.classList.contains('rod')) { var h = n.closest('.host'), o = was.find(function (x) { return x[0] === h; }), p = h.getBoundingClientRect(); dx -= o[1].left - p.left; dy -= o[1].top - p.top; }
      if (Math.abs(dx) + Math.abs(dy) > 1) n.animate([{ transform: 'translate(' + dx + 'px,' + dy + 'px)' }, { transform: 'none' }], { duration: 420, easing: 'cubic-bezier(.3,.8,.3,1)' });
    });
  }
  function write(h) { var n = points(h), l = level(n), t = h.querySelector('.lvl'), nil = h.querySelector('.nil'); if (!n && !nil) { nil = document.createElement('span'); nil.className = 'nil'; nil.textContent = say.none; t.after(nil); } h.querySelector('.sum').textContent = n; t.textContent = say.levels[l]; t.className = 'lvl ' + l.toLowerCase(); h.classList.toggle('none', !n); return n; }
  function order() { Array.prototype.slice.call(list.children).sort(function (a, b) { return points(b) - points(a) || first.findIndex(function (f) { return f.el === a; }) - first.findIndex(function (f) { return f.el === b; }); }).forEach(function (h) { list.append(h); }); }
  // takes one rod off its row. The white one goes with it when only five ports are left
  function lift(r) {
    var h = r.closest('.host'), also = false; if (r.getAttribute('data-kind') !== 'flaw') h.setAttribute('data-ports', +h.getAttribute('data-ports') - 1);
    r.remove(); var many = h.querySelector('[data-kind=many]'), n = +h.getAttribute('data-ports');
    if (many) { if (n > 5) many.querySelector('b').textContent = n; else { many.remove(); also = true; } }
    return also;
  }
  function whole() { return Array.prototype.reduce.call(list.children, function (n, h) { return n + points(h); }, 0); }
  function telnet() { return Array.prototype.filter.call(list.querySelectorAll('.rod'), function (r) { return r.querySelector('b').textContent === 'telnet'; }); }
  function ends(s) { return /[.]$/.test(s) ? s : s + '.'; }
  all.hidden = false;
  list.addEventListener('click', function (e) {
    var r = e.target.closest('.rod'); if (!r) return;
    var h = r.closest('.host'), a = points(h), was = places(), next = r.nextElementSibling || r.previousElementSibling, also = lift(r), b = write(h); order(); slide(was); back.hidden = false; all.hidden = !telnet().length;
    told.textContent = ends(say.move.replace('{h}', h.getAttribute('data-name')).replace('{a}', a).replace('{b}', b).replace('{level}', say.level[level(b)]).replace('{place}', say.place[Array.prototype.indexOf.call(list.children, h)]) + (also ? (/^[^A-Za-z]/.test(say.also) ? '' : ' ') + say.also : ''));
    (next && next.isConnected ? next : back).focus({ preventScroll: true });
  });
  all.addEventListener('click', function () {
    restore(); var a = whole(), was = places(); telnet().forEach(lift); Array.prototype.forEach.call(list.children, write); order(); slide(was); back.hidden = false; all.hidden = true;
    told.textContent = ends(say.all.replace('{a}', a).replace('{b}', whole())); back.focus({ preventScroll: true });
  });
  function restore() { first.forEach(function (f) { f.el.innerHTML = f.html; f.el.setAttribute('data-ports', f.ports); f.el.classList.toggle('none', !points(f.el)); list.append(f.el); }); }
  back.addEventListener('click', function () { restore(); told.textContent = ''; back.hidden = true; all.hidden = false; all.focus({ preventScroll: true }); });
})();
