// A needle goes through a hole, the deck is lifted, and the cards that are cut open there fall. One needle for the upper edge, one for the lower.
(function () {
  'use strict';
  var keys = document.getElementById('keys'), asks = document.querySelectorAll('#asks li'), bars = document.querySelectorAll('.rack i'), count = document.getElementById('count'), need = document.getElementById('need');
  if (!keys) return;
  var say = JSON.parse(keys.getAttribute('data-say')), at = { w: null, a: null };

  function lift() {
    var n = 0;
    Array.prototype.forEach.call(asks, function (li, i) {
      var falls = (at.w || at.a) && (!at.w || li.getAttribute('data-where').split(' ').indexOf(at.w) >= 0) && (!at.a || li.getAttribute('data-what').split(' ').indexOf(at.a) >= 0);
      if (falls) n++;
      li.hidden = !falls; bars[i].classList.toggle('fell', !!falls);
    });
    count.textContent = !(at.w || at.a) ? say.na : n === 0 ? say.n0 : n === 1 ? say.n1 : n === 2 ? say.n2 : (n % 100 >= 3 && n % 100 <= 10 ? say.n3 : say.n4).replace('{n}', n);
    var b = keys.querySelector('[data-w="' + at.w + '"] small');
    need.textContent = b && n ? say.need.replace('{x}', b.textContent) : '';
  }
  Array.prototype.forEach.call(keys.querySelectorAll('.hole'), function (b) {
    var k = b.hasAttribute('data-w') ? 'w' : 'a';
    b.addEventListener('click', function () {
      var v = b.getAttribute('data-' + k); at[k] = at[k] === v ? null : v;
      Array.prototype.forEach.call(b.parentNode.children, function (x) { x.setAttribute('aria-pressed', String(x.getAttribute('data-' + k) === at[k])); });
      lift();
    });
  });
  keys.querySelector('[data-w="s"]').click();
})();
