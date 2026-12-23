// Three entities in one table: the row that is chosen brings its own evidence under the table. Without this script all three stand one after another.
(function () {
  'use strict';
  var table = document.querySelector('.pick'); if (!table) return;
  var ways = Array.prototype.slice.call(table.querySelectorAll('button')), files = Array.prototype.slice.call(document.querySelectorAll('.file'));
  function show(key) {
    ways.forEach(function (b) { var on = b.getAttribute('data-for') === key; b.setAttribute('aria-pressed', String(on)); b.closest('tr').classList.toggle('on', on); });
    files.forEach(function (f) { f.hidden = f.id !== 'f-' + key; });
  }
  ways.forEach(function (b) { b.closest('tr').addEventListener('click', function () { show(b.getAttribute('data-for')); }); });
  table.classList.add('live'); show(ways[0].getAttribute('data-for'));
})();
