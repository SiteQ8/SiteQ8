// The dashboard: three repairs, eight real runs of the tool, and the needle, the lamps and the list of each. Then the parts under the bonnet.
(function () {
  'use strict';
  var box = document.querySelector('.cluster'), needle = box.querySelector('.needle'), wheels = box.querySelectorAll('.wheels b'), lamps = box.querySelectorAll('.lamps li');
  var scores = box.getAttribute('data-scores').split(' '), digits = box.getAttribute('data-digits').split(' '), counts = box.getAttribute('data-counts').split(' ');
  var knobs = document.querySelectorAll('.knobs input'), each = Array.prototype.forEach;
  function read() {
    var n = 0;
    each.call(knobs, function (k) { if (k.checked) n += +k.value; });
    needle.style.transform = 'translateX(' + scores[n] * 7.4 + 'px)';
    each.call(wheels, function (b, i) { b.textContent = digits[n].charAt(i); });
    each.call(lamps, function (l, i) { var c = +counts[n].split(',')[i]; l.classList.toggle('on', c > 0); l.lastElementChild.textContent = c; });
    each.call(document.querySelectorAll('.glove ol, .says p'), function (x) { x.hidden = +x.getAttribute('data-n') !== n; });
  }
  each.call(knobs, function (k) { k.checked = false; k.addEventListener('change', read); });
  read();
  var spots = document.querySelectorAll('.spot'), sheets = document.querySelectorAll('.sheet');
  each.call(spots, function (s) {
    s.addEventListener('click', function () {
      var k = s.getAttribute('data-k');
      each.call(spots, function (x) { x.setAttribute('aria-pressed', String(x === s)); });
      each.call(sheets, function (x) { x.hidden = x.getAttribute('data-k') !== k; });
    });
  });
})();
