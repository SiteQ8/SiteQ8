// The three logs that are off in a new account. Turn one on and the trace it holds is kept, and the count under the table with it.
(function () {
  'use strict';
  var box = document.querySelector('.keep'), count = document.querySelector('.count'); if (!box || !count) return;
  var words = JSON.parse(count.getAttribute('data-say')), all = function (s) { return Array.prototype.slice.call(box.querySelectorAll(s)); };
  all('[role=switch]').forEach(function (b) {
    b.disabled = false;
    b.addEventListener('click', function () {
      var on = b.getAttribute('aria-checked') !== 'true'; b.setAttribute('aria-checked', on ? 'true' : 'false'); b.querySelector('span').textContent = on ? words.on : words.off;
      all('.m[data-c="' + b.getAttribute('data-c') + '"]').forEach(function (m) { m.classList.toggle('in', on); m.querySelector('span').textContent = on ? words.kept : words.lost; });
      var n = all('.m.in').length; count.querySelector('b').textContent = n; count.querySelector('span').textContent = n === 8 ? words.full : '';
    });
  });
})();
