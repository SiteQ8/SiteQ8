// The number on the front of the card. Press a digit, and the tests that card_data_detector.py makes of every long number in a file are made again here.
(function () {
  'use strict';
  // the first digits and the lengths of each brand, as they stand in the script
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
    return n.split('').map(function (c, i) {
      var v = +c;
      if ((n.length - 1 - i) % 2) { v *= 2; if (v > 9) v -= 9; }
      return v;
    });
  }
  function read(n) {
    var w = weigh(n), sum = w.reduce(function (a, b) { return a + b; }, 0);
    var brand = BRANDS.filter(function (b) { return b[1].test(n); })[0] || null;
    var fits = !!brand && brand[2].indexOf(n.length) > -1;
    var card = fits && sum % 10 === 0;
    var local = n.length === 16 && LOCAL.test(n);
    var known = card && TESTS.indexOf(n) > -1;
    return { weights: w, sum: sum, brand: brand, fits: fits, card: card, local: local, known: known,
      found: (card && !known) || local, masked: n.slice(0, 4) + new Array(Math.max(0, n.length - 8) + 1).join('*') + n.slice(-4) };
  }
  if (typeof module !== 'undefined') { module.exports = read; return; }

  var box = document.getElementById('digits');
  if (!box) return;
  var say = JSON.parse(box.getAttribute('data-say'));
  var picks = Array.prototype.slice.call(document.querySelectorAll('.pick [data-n]'));
  var less = document.getElementById('less'), more = document.getElementById('more');
  var el = function (id) { return document.getElementById(id); };
  var marks = el('marks');
  var number = picks[0].getAttribute('data-n');
  var LEAST = 8, MOST = 19;

  function fill(t, o) { return t.replace(/\{(\w)\}/g, function (m, k) { return o[k]; }); }
  function digits(n) { return n + (n > 10 ? say.many : say.few); }
  function shape(d) { return ['lo', 'hi', 'fa'].map(function (k) { return '<use class="' + k + '" href="#g' + d + '"/>'; }).join(''); }

  function button() {
    var b = document.createElement('button');
    b.type = 'button';
    b.innerHTML = '<svg viewBox="-1.8 -1.8 13.8 19.8" aria-hidden="true"></svg><i></i>';
    return b;
  }
  function all() { return Array.prototype.slice.call(box.querySelectorAll('button')); }

  function draw() {
    var r = read(number), n = number.length, have = all();
    if (have.length !== n) {                       // digits stand in groups of four
      while (have.length < n) have.push(button());
      have.length = n;
      box.textContent = '';
      for (var g = 0; g < n; g += 4) {
        var span = document.createElement('span');
        have.slice(g, g + 4).forEach(function (b) { span.appendChild(b); });
        box.appendChild(span);
      }
    }
    box.style.setProperty('--n', n);
    box.style.setProperty('--g', Math.ceil(n / 4));
    ['--n', '--g'].forEach(function (k) { marks.style.setProperty(k, box.style.getPropertyValue(k)); });
    marks.style.setProperty('--b', r.brand ? number.match(r.brand[1])[0].length : 1);
    have.forEach(function (b, i) {
      var d = number.charAt(i), low = b.lastChild;
      if (b.getAttribute('data-d') !== d) { b.setAttribute('data-d', d); b.firstChild.innerHTML = shape(d); }
      b.setAttribute('aria-label', fill(say.digit, { i: i + 1, n: n, d: d }));
      low.textContent = r.weights[i];
      low.className = (n - 1 - i) % 2 ? 'twice' : '';
    });

    var name = r.brand ? r.brand[0] : '';
    var lengths = r.brand ? r.brand[2].slice().sort() : [];
    var list = lengths.length > 1 ? lengths.slice(0, -1).join(', ') + say.alt + lengths[lengths.length - 1] : lengths.join('');
    el('begin').textContent = r.brand ? fill(say.begin, { b: name }) : say.nobegin;
    el('begin').className = r.brand ? '' : 'no';
    el('long').textContent = fill(r.fits ? say.len : r.brand ? say.badlen : say.nolen, { n: digits(n), b: name, l: list });
    el('long').className = r.brand && !r.fits ? 'no' : '';
    el('sum').textContent = fill(r.sum % 10 ? say.badsum : say.sum, { s: r.sum });
    el('sum').className = 'sum' + (r.sum % 10 ? ' no' : '');

    var a = el('answer');
    a.textContent = '';
    var words = document.createElement('span');
    words.textContent = r.found ? (r.local && !r.card ? say.local : say.prints) : r.known ? say.test : say.silent;
    a.appendChild(words);
    if (r.found) { a.appendChild(document.createTextNode(' ')); var m = document.createElement('bdi'); m.textContent = r.masked; a.appendChild(m); }

    picks.forEach(function (p) { p.setAttribute('aria-pressed', String(p.getAttribute('data-n') === number)); });
    less.disabled = n <= LEAST;
    more.disabled = n >= MOST;
  }

  function turn(i, by) { number = number.slice(0, i) + (+number.charAt(i) + by + 10) % 10 + number.slice(i + 1); draw(); }
  box.addEventListener('click', function (e) { var b = e.target.closest('button'); if (b) turn(all().indexOf(b), 1); });
  box.addEventListener('keydown', function (e) {
    var b = e.target.closest('button'), k = e.key, list = all(), i = list.indexOf(b);
    if (!b) return;
    if (/^[0-9]$/.test(k)) { number = number.slice(0, i) + k + number.slice(i + 1); draw(); if (list[i + 1]) list[i + 1].focus(); }
    else if (k === 'ArrowUp' || k === 'ArrowDown') turn(i, k === 'ArrowUp' ? 1 : -1);
    else if (k === 'ArrowRight' && list[i + 1]) list[i + 1].focus();
    else if (k === 'ArrowLeft' && i) list[i - 1].focus();
    else return;
    e.preventDefault();
  });
  picks.forEach(function (p) { p.addEventListener('click', function () { number = p.getAttribute('data-n'); draw(); }); });
  less.addEventListener('click', function () { if (number.length > LEAST) { number = number.slice(0, -1); draw(); } });
  more.addEventListener('click', function () { if (number.length < MOST) { number += '0'; draw(); } });
  draw();
})();
