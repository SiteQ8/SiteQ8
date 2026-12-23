// The umbrella turns until the worst gap that is still open faces the reader. A gap that is sewn gives its panel the points back.
(function () {
  'use strict';
  var all = function (s) { return Array.prototype.slice.call(document.querySelectorAll(s)); };
  var turn = document.querySelector('.whole .turn'), list = document.querySelector('.gaps'), gaps = all('.gaps li'), left = all('.whole .left');
  var sew = document.querySelector('.sew'), again = document.querySelector('.again'), done = document.querySelector('.done'), out = document.querySelector('.keep output');
  if (!turn || !gaps.length) return;
  var at = 0, angle = 0;
  function show() {
    var lost = [0, 0, 0, 0, 0, 0];
    gaps.forEach(function (li, i) {
      li.classList.toggle('sewn', i < at);
      li.classList.toggle('now', i === at);
      document.querySelector('.whole [data-g="' + i + '"]').classList.toggle('mended', i < at);
      if (i >= at) lost[+li.dataset.p] += +li.dataset.n;
    });
    left.forEach(function (t) { t.textContent = 100 - lost[+t.dataset.p]; });
    gaps.forEach(function (li) { li.querySelector('.where b').textContent = 100 - lost[+li.dataset.p]; });
    out.textContent = Math.round(100 - lost.reduce(function (a, b) { return a + b; }) / 6);
    if (at < gaps.length) {
      var want = -60 * gaps[at].dataset.p;
      angle = want + 360 * Math.round((angle - want) / 360);     // the shorter way round
      turn.style.setProperty('transform', 'rotate(' + angle + 'deg)');
    }
    sew.hidden = at === gaps.length;
    done.hidden = at < gaps.length;
    again.hidden = at === 0;
  }
  sew.addEventListener('click', function () { at += 1; show(); if (sew.hidden) again.focus(); });
  again.addEventListener('click', function () { at = 0; show(); sew.focus(); });
  document.querySelector('.acts').hidden = false;
  list.classList.add('live');
  show();
})();
