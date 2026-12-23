// The fruit: a segment is pulled out when you choose it, and the tray says what that test does and what it found.
(function () {
  'use strict';
  var segments = document.querySelectorAll('.seg'), tests = document.querySelectorAll('.test'), each = Array.prototype.forEach;
  function choose(k) {
    each.call(segments, function (s) { s.setAttribute('aria-pressed', String(s.getAttribute('data-k') === k)); });
    each.call(tests, function (t) { t.hidden = t.getAttribute('data-k') !== k; });
  }
  each.call(segments, function (s) {
    var k = s.getAttribute('data-k');
    s.addEventListener('click', function () { choose(k); });
    s.addEventListener('keydown', function (e) { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); choose(k); } });
  });
  choose('sqli');
})();
