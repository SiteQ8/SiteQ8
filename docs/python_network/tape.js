// The visitor pulls the tape through the gate: with a finger, the mouse, the arrow keys or the button. What has passed the gate is printed in the table, letter by letter, out of the same bytes as the holes.
(function () {
  'use strict';
  var box = document.querySelector('.reader'), pull = box.querySelector('.pull'), gate = box.querySelector('.gate'), go = document.querySelector('.go');
  var text = box.dataset.text, lead = +box.dataset.lead, lamps = gate.querySelectorAll('i'), letter = gate.querySelector('b'), bits = gate.querySelector('span');
  var rows = Array.prototype.slice.call(document.querySelectorAll('.out tbody tr')), marks = Array.prototype.slice.call(box.querySelectorAll('.pw')), last = null, run = 0;
  var calm = window.matchMedia && matchMedia('(prefers-reduced-motion: reduce)').matches;
  function pitch() { return pull.scrollWidth / (text.length + 2 * lead); }
  function place(i) { return (lead + i + 0.5) * pitch() - pull.clientWidth / 2; }                 // where the tape has to stand for letter i to be in the gate
  function read() {
    var i = Math.max(-1, Math.min(text.length, Math.round((pull.scrollLeft + pull.clientWidth / 2) / pitch() - lead - 0.5))); if (i === last) return; last = i;
    var ch = text.charAt(i), code = ch ? ('0000000' + ch.charCodeAt(0).toString(2)).slice(-8) : '', lines = text.slice(0, i + 1).split('\n'), n = lines.length - 1;
    Array.prototype.forEach.call(lamps, function (l, k) { l.className = code.charAt(k) === '1' ? 'on' : ''; });
    letter.textContent = ch === '\n' ? '⏎' : ch === ' ' ? '␣' : ch; bits.textContent = code;
    rows.forEach(function (r, k) { var c = r.lastElementChild; c.textContent = k < 4 ? lines[k] || '' : lines.slice(4).filter(Boolean).join(' / '); if (r.className) r.classList.toggle('got', n > k); });
    marks.forEach(function (m) { m.classList.toggle('on', i >= +m.dataset.end); });
  }
  function stop() { cancelAnimationFrame(run); run = 0; go.textContent = go.dataset.go; }
  function start() {
    if (last >= text.length - 1) pull.scrollLeft = place(-1);
    if (calm) { var next = text.indexOf('\n', Math.max(0, last + 1)); pull.scrollLeft = place(next < 0 ? text.length : next); return; }      // without motion the button takes one line at a time
    var from = pull.scrollLeft, t0 = null; go.textContent = go.dataset.stop;
    run = requestAnimationFrame(function step(t) { if (t0 === null) t0 = t; pull.scrollLeft = from + (t - t0) / 1000 * 11 * pitch(); if (last >= text.length || pull.scrollLeft >= pull.scrollWidth - pull.clientWidth - 1) stop(); else run = requestAnimationFrame(step); });
  }
  var hold = null;
  pull.addEventListener('pointerdown', function (e) { if (run) stop(); if (e.pointerType !== 'mouse' || e.button) return; hold = { x: e.clientX, at: pull.scrollLeft }; pull.setPointerCapture(e.pointerId); pull.classList.add('held'); });
  pull.addEventListener('pointermove', function (e) { if (hold) pull.scrollLeft = hold.at - (e.clientX - hold.x); });
  ['pointerup', 'pointercancel'].forEach(function (n) { pull.addEventListener(n, function () { hold = null; pull.classList.remove('held'); }); });
  pull.addEventListener('wheel', function () { if (run) stop(); }, { passive: true });
  pull.addEventListener('keydown', function (e) { var d = e.key === 'ArrowRight' ? 1 : e.key === 'ArrowLeft' ? -1 : 0; if (!d) return; e.preventDefault(); if (run) stop(); pull.scrollLeft = place(Math.max(-1, Math.min(text.length, last + d))); });
  pull.addEventListener('scroll', read, { passive: true });
  go.hidden = false; go.addEventListener('click', function () { if (run) stop(); else start(); });
  box.classList.add('live');
  function home() { var i = last === null ? -1 : last; last = null; pull.scrollLeft = place(i); read(); }
  home(); addEventListener('resize', home); addEventListener('load', function () { if (last < 0) home(); });
})();
