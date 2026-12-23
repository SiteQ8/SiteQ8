// The board: the number above a column tells what that kind of challenge is, and a tile turns over and shows what the tool asks for and what it runs. The tiles are in tiles.js.
(function () {
  'use strict';
  var part = document.getElementById('board'), T = window.TILES; if (!part || !T) return;
  var ar = document.documentElement.lang === 'ar', w = part.dataset, card = part.querySelector('.card'), all = part.querySelectorAll('.kind, .tiles button');
  part.classList.add('js');
  function put(tag, text, cls, into) { var n = document.createElement(tag); if (text !== null) n.textContent = text; if (cls) n.className = cls; into.appendChild(n); return n; }
  function show(k, n) {
    var li = part.querySelector('.k' + k);
    Array.prototype.forEach.call(part.querySelectorAll('.now'), function (x) { x.classList.remove('now'); }); li.classList.add('now');
    Array.prototype.forEach.call(all, function (b) { if (b.dataset.k === k && (b.dataset.n || '') === (n || '')) b.setAttribute('aria-current', 'true'); else b.removeAttribute('aria-current'); });
    card.textContent = '';
    if (!n) { put('p', w.only.replace('{a}', k), 'press', card); put('h3', li.querySelector('.kind span').textContent, '', card); put('p', li.querySelector('p').textContent, 'big', card); return; }
    var t = T[k][n - 1]; put('p', w.press.replace('{a}', k).replace('{b}', n), 'press', card); put('h3', t.n, '', card);
    var dl = put('dl', null, '', card), row = function (a, b, cls) { var d = put('div', null, '', dl); put('dt', a, '', d); put('dd', b, cls, d); };
    if (t.in) { row(w.give, t.in.join('\n')); row(w.says, t.out, 'lit'); return; }
    if (t.q.length) row(w.asks, t.q.join('\n'));
    if (t.run) row(w.runs, t.run, 'lit'); else row(w.gets, t.get[ar ? 1 : 0], 'w');
  }
  part.addEventListener('click', function (ev) { var b = ev.target.closest('button'); if (b) show(b.dataset.k, b.dataset.n); });
  show('3', '19');
}());
