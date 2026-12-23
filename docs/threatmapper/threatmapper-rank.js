// Works the order of the machines out again when a finding is closed or opened. The sum is that of calculate_risk_score in the tool:
// 3 for a service, 5 for a flaw, 1 when more than five ports are open and 2 when more than ten.
(function () {
  'use strict';
  var box = document.querySelector('.rank'); if (!box) return;
  var list = box.querySelector('ol'), say = JSON.parse(box.getAttribute('data-say')), told = document.querySelector('.told p'), all = document.querySelector('.told .all'), back = document.querySelector('.told .back');
  var each = function (n, f) { Array.prototype.forEach.call(n, f); }, first = Array.prototype.slice.call(list.children), calm = window.matchMedia && matchMedia('(prefers-reduced-motion: reduce)').matches;
  var shut = function (b) { return b.getAttribute('aria-pressed') === 'true'; };
  function sum(m) {
    var ports = +m.getAttribute('data-ports'), n = 0;
    each(m.querySelectorAll('[data-n]'), function (f) { var off = shut(f.querySelector('button')); f.classList.toggle('off', off); if (!off) n += +f.getAttribute('data-n'); else if (f.getAttribute('data-kind') === 'service') ports -= 1; });
    var many = m.querySelector('[data-many]'), k = ports > 10 ? 2 : ports > 5 ? 1 : 0;
    if (many) { many.hidden = !k; many.className = 'n' + (k || 1); many.querySelector('b').textContent = ports; }
    return n + k;
  }
  function level(n) { return n >= say.limits[0] ? 'critical' : n >= say.limits[1] ? 'high' : n >= say.limits[2] ? 'medium' : 'low'; }
  function points(m) { return +m.querySelector('.pts b').textContent; }
  function whole() { return Array.prototype.reduce.call(list.children, function (n, m) { return n + points(m); }, 0); }
  function telnet() { return Array.prototype.filter.call(list.querySelectorAll('button'), function (b) { return b.getAttribute('data-s') === 'telnet' && !shut(b); }); }
  // every line slides from where it was to where it is
  function again() {
    var was = first.map(function (m) { return m.getBoundingClientRect().top; });
    first.forEach(function (m) { var n = sum(m), l = level(n); m.setAttribute('data-lv', l); m.querySelector('.pts b').textContent = n; m.querySelector('.pts span').textContent = say.levels[l]; });
    first.slice().sort(function (a, b) { return points(b) - points(a) || first.indexOf(a) - first.indexOf(b); }).forEach(function (m) { list.appendChild(m); });
    if (!calm && list.animate) first.forEach(function (m, i) { var d = was[i] - m.getBoundingClientRect().top; if (Math.abs(d) > 1) m.animate([{ transform: 'translateY(' + d + 'px)' }, { transform: 'none' }], { duration: 380, easing: 'cubic-bezier(.3,.8,.3,1)' }); });
    back.hidden = !list.querySelector('[aria-pressed=true]'); all.hidden = !telnet().length;
  }
  function put(b, on) { b.setAttribute('aria-pressed', on ? 'true' : 'false'); }
  each(list.querySelectorAll('button'), function (b) { b.disabled = false; });
  list.addEventListener('click', function (e) {
    var b = e.target.closest('button'); if (!b) return;
    var m = b.closest('.row'), a = points(m); put(b, !shut(b)); again(); b.focus({ preventScroll: true }); var n = points(m);
    told.textContent = say.move.replace('{h}', m.getAttribute('data-name')).replace('{a}', a).replace('{b}', n).replace('{level}', say.levels[level(n)]).replace('{place}', say.place[Array.prototype.indexOf.call(list.children, m)]);
  });
  all.addEventListener('click', function () { each(list.querySelectorAll('button'), function (b) { put(b, false); }); again(); var a = whole(); telnet().forEach(function (b) { put(b, true); }); again(); told.textContent = say.all.replace('{a}', a).replace('{b}', whole()); back.focus({ preventScroll: true }); });
  back.addEventListener('click', function () { each(list.querySelectorAll('button'), function (b) { put(b, false); }); again(); told.textContent = ''; all.focus({ preventScroll: true }); });
  all.hidden = false;
})();
