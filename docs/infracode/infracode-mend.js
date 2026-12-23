// Press a numbered line and it is mended, in the file and in the drawing. The score takes off for each mistake what the tool takes off for it.
(function () {
  'use strict';
  var all = function (q) { return Array.prototype.slice.call(document.querySelectorAll(q)); };
  var faults = all('.fault'), box = document.querySelector('.score'), again = box.querySelector('.again'), done = document.querySelector('.done');
  function count() {
    var left = faults.filter(function (f) { return !f.classList.contains('mended'); });
    var off = left.reduce(function (sum, f) { return sum + Number(f.getAttribute('data-cost')); }, 0);
    box.querySelector('.n').textContent = Math.max(0, 100 - off); box.querySelector('.off').textContent = off;
    box.classList.toggle('clean', !left.length); again.hidden = left.length === faults.length; done.hidden = !!left.length;
    all('[data-left]').forEach(function (x) { x.textContent = left.filter(function (f) { return f.getAttribute('data-level') === x.getAttribute('data-left'); }).length; });
  }
  function set(f, on) {
    f.classList.toggle('mended', on); f.querySelector('button').setAttribute('aria-pressed', String(on));
    all('svg [data-rule="' + f.getAttribute('data-rule') + '"]').forEach(function (g) { g.classList.toggle('mended', on); });
  }
  faults.forEach(function (f) { f.querySelector('button').addEventListener('click', function () { set(f, !f.classList.contains('mended')); count(); }); });
  again.addEventListener('click', function () { faults.forEach(function (f) { set(f, false); }); count(); faults[0].querySelector('button').focus(); });
})();
