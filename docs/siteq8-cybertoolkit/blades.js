// Choose a number of the menu, or a blade, and that blade comes out of the handle and says what it said about the shop. Number 11 opens 2 to 8, and 0 shuts the knife.
(function () {
  'use strict';
  var part = document.getElementById('blades'); if (!part) return;
  part.classList.add('js');
  var keys = part.querySelectorAll('li button');
  function all(sel, f) { Array.prototype.forEach.call(part.querySelectorAll(sel), f); }
  function choose(n) {
    all('.b, .no', function (x) { var k = +x.getAttribute('data-n'); x.classList.toggle('on', n === 11 ? k > 1 && k < 9 : k === n); });
    all('.says', function (x) { x.hidden = x.id !== 'says' + n; });
    Array.prototype.forEach.call(keys, function (b) { if (+b.getAttribute('data-n') === n) b.setAttribute('aria-current', 'true'); else b.removeAttribute('aria-current'); });
  }
  part.addEventListener('click', function (ev) {
    var x = ev.target.closest('li button, .b, .no'); if (!x) return;
    var y = x.getBoundingClientRect().top; choose(+x.getAttribute('data-n'));
    if (x.tagName === 'BUTTON') window.scrollBy(0, x.getBoundingClientRect().top - y);        // on a phone the answer above it has closed, and the button stays under the finger
  });
  choose(11);
}());
