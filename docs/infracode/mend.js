// Press a red line and it is mended, in the file and in the drawing. The score takes off for each mistake what the tool takes off for it.
(function () {
  'use strict';
  var all = function (q) { return Array.prototype.slice.call(document.querySelectorAll(q)); };
  var faults = all('.fault'), box = document.querySelector('.score'), n = box.querySelector('.n'), again = box.querySelector('.again'), done = document.querySelector('.done');
  function count() {
    var left = faults.filter(function (f) { return !f.classList.contains('mended'); });
    var score = Math.max(0, 100 - left.reduce(function (sum, f) { return sum + Number(f.getAttribute('data-cost')); }, 0));
    n.textContent = score; box.classList.toggle('clean', !left.length); again.hidden = left.length === faults.length; done.hidden = !!left.length;
    all('[data-left]').forEach(function (x) { var c = left.filter(function (f) { return f.getAttribute('data-level') === x.getAttribute('data-left'); }).length; x.querySelector('i').textContent = c; x.classList.toggle('none', !c); });
  }
  function set(f, on) {
    f.classList.toggle('mended', on); f.querySelector('button').setAttribute('aria-pressed', String(on));
    all('.shop [data-rule="' + f.getAttribute('data-rule') + '"]').forEach(function (g) { g.classList.toggle('mended', on); });
  }
  faults.forEach(function (f) { f.querySelector('button').addEventListener('click', function () { set(f, !f.classList.contains('mended')); count(); }); });
  again.addEventListener('click', function () { faults.forEach(function (f) { set(f, false); }); count(); });
})();
