// The tide of the trap: a line of the query is chosen, the water falls, and the messages that the line drops swim away.
(function () {
  'use strict';
  document.documentElement.classList.add('js');
  var box = document.getElementById('hadra'); if (!box) return;
  var LEVEL = [40, 118, 214, 312, 676];
  var water = box.querySelector('.water'), buttons = box.querySelectorAll('.lines button'), mail = box.querySelectorAll('.mail li');
  var fish = Array.prototype.map.call(box.querySelectorAll('.fish g'), function (g) { return { g: g, at: g.getAttribute('data-p').split(';').map(function (p) { return p.split(','); }) }; });

  function tide(k) {
    box.setAttribute('data-k', k);
    water.style.setProperty('transform', 'translateY(' + LEVEL[k] + 'px)');
    Array.prototype.forEach.call(buttons, function (b) { b.setAttribute('aria-pressed', String(+b.getAttribute('data-k') === k)); });
    Array.prototype.forEach.call(mail, function (li, i) {
      var gone = li.getAttribute('data-gone'), out = gone !== '' && k >= +gone, kept = gone === '' && k === 4, f = fish[i], p = f.at[Math.min(k, f.at.length - 1)];
      li.classList.toggle('out', out); li.classList.toggle('in', kept);
      f.g.classList.toggle('gone', out); f.g.classList.toggle('kept', kept);
      f.g.style.setProperty('transform', 'translate(' + p[0] + 'px,' + p[1] + 'px)');
    });
  }
  Array.prototype.forEach.call(buttons, function (b) { b.addEventListener('click', function () { tide(+b.getAttribute('data-k')); }); });
  tide(0);
})();
