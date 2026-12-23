// The three questions that card_data_detector.py puts to every long number in a file, put to the number on the page. Press a digit and they are asked again.
// hand/M365-PCI-Kuwait-Scanner-check.py holds this script against the detector with thousands of numbers.
(function () {
  'use strict';
  // the first digits and the lengths of each brand, as they stand in the detector
  var BRANDS = [
    ['Visa', /^4/, [16, 19, 13]],
    ['Mastercard', /^(5[1-5]|222[1-9]|22[3-9]|2[3-6]|27[01]|2720)/, [16]],
    ['American Express', /^3[47]/, [15]],
    ['Discover', /^(6011|64[4-9]|65)/, [16]],
    ['Diners Club', /^3[0689]/, [14]],
    ['JCB', /^(352[89]|35[3-8])/, [16]]
  ];
  var LOCAL = /^(627780|440621|409167|409168|409169|409170|427780|527780|540962)/;
  var TESTS = ['4111111111111111', '4000000000000002', '5555555555554444', '5105105105105100', '378282246310005', '371449635398431'];

  function weigh(n) {
    return n.split('').map(function (c, i) { var v = +c; if ((n.length - 1 - i) % 2) { v *= 2; if (v > 9) v -= 9; } return v; });
  }
  function read(n) {
    var w = weigh(n), sum = w.reduce(function (a, b) { return a + b; }, 0);
    var brand = BRANDS.filter(function (b) { return b[1].test(n); })[0] || null;
    var fits = !!brand && brand[2].indexOf(n.length) > -1, card = fits && sum % 10 === 0;
    var local = n.length === 16 && LOCAL.test(n), known = card && TESTS.indexOf(n) > -1;
    return { weights: w, sum: sum, brand: brand, fits: fits, card: card, local: local, known: known,
      found: (card && !known) || local, masked: n.slice(0, 4) + new Array(Math.max(0, n.length - 8) + 1).join('*') + n.slice(-4) };
  }
  if (typeof module !== 'undefined') { module.exports = read; return; }

  var box = document.querySelector('.work'); if (!box) return;
  var say = JSON.parse(box.getAttribute('data-say')), el = function (id) { return document.getElementById(id); }, list = function (n) { return Array.prototype.slice.call(n); };
  var digits = el('digits'), times = el('times'), counts = el('counts'), picks = list(document.querySelectorAll('[data-n]')), less = el('less'), more = el('more');
  var number = box.getAttribute('data-number'), LEAST = 8, MOST = 19;
  function fill(t, o) { return t.replace(/\{(\w)\}/g, function (m, k) { return o[k]; }); }
  function long(n) { return n + (n > 10 ? say.many : say.few); }
  function match(row, n, tag) { while (row.children.length < n) { var c = document.createElement(tag); if (tag === 'button') c.type = 'button'; row.appendChild(c); } while (row.children.length > n) row.removeChild(row.lastChild); return list(row.children); }
  function mark(id, ok, words) { var m = el(id); m.className = 'state ' + (ok ? 'ok' : 'bad'); m.nextElementSibling.textContent = words; m.firstChild.textContent = ok ? say.yes : say.no; }

  function draw() {
    var r = read(number), n = number.length; box.style.setProperty('--n', n);
    match(digits, n, 'button').forEach(function (b, i) { b.textContent = number.charAt(i); b.className = (n - 1 - i) % 2 ? 'x2' : ''; b.setAttribute('aria-label', fill(say.digit, { i: i + 1, n: n, d: number.charAt(i) })); });
    match(times, n, 'span').forEach(function (b, i) { var two = (n - 1 - i) % 2; b.textContent = two ? 2 : 1; b.className = two ? 'x2' : ''; });
    match(counts, n, 'span').forEach(function (b, i) { b.textContent = r.weights[i]; b.className = (n - 1 - i) % 2 ? 'x2' : ''; });
    var name = r.brand ? r.brand[0] : '', all = r.brand ? r.brand[2].slice().sort() : [], sizes = all.length > 1 ? all.slice(0, -1).join(', ') + say.alt + all[all.length - 1] : all.join('');
    mark('begin', !!r.brand, r.brand ? fill(say.begin, { b: name }) : say.nobegin);
    mark('long', r.fits, fill(r.fits ? say.len : r.brand ? say.badlen : say.nolen, { n: long(n), b: name, l: sizes }));
    mark('sum', r.sum % 10 === 0, fill(r.sum % 10 ? say.badsum : say.sum, { s: r.sum }));
    var a = el('answer'); a.textContent = r.found ? (r.local && !r.card ? say.local : say.prints) : r.known ? say.test : say.silent;
    if (r.found) { var m = document.createElement('bdi'); m.textContent = r.masked; a.appendChild(document.createTextNode(' ')); a.appendChild(m); }
    picks.forEach(function (p) { p.setAttribute('aria-pressed', String(p.getAttribute('data-n') === number)); });
    less.disabled = n <= LEAST; more.disabled = n >= MOST;
  }
  function turn(i, by) { number = number.slice(0, i) + (+number.charAt(i) + by + 10) % 10 + number.slice(i + 1); draw(); }
  digits.addEventListener('click', function (e) { var b = e.target.closest('button'); if (b) turn(list(digits.children).indexOf(b), 1); });
  digits.addEventListener('keydown', function (e) {
    var b = e.target.closest('button'), k = e.key, all = list(digits.children), i = all.indexOf(b); if (!b) return;
    if (/^[0-9]$/.test(k)) { number = number.slice(0, i) + k + number.slice(i + 1); draw(); if (all[i + 1]) all[i + 1].focus(); }
    else if (k === 'ArrowUp' || k === 'ArrowDown') turn(i, k === 'ArrowUp' ? 1 : -1);
    else if (k === 'ArrowRight' && all[i + 1]) all[i + 1].focus();
    else if (k === 'ArrowLeft' && i) all[i - 1].focus();
    else return;
    e.preventDefault();
  });
  picks.forEach(function (p) { p.disabled = false; p.addEventListener('click', function () { number = p.getAttribute('data-n'); draw(); }); });
  less.addEventListener('click', function () { if (number.length > LEAST) { number = number.slice(0, -1); draw(); } });
  more.addEventListener('click', function () { if (number.length < MOST) { number += '0'; draw(); } });
  less.parentNode.hidden = false; draw();
})();
