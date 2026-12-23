// Press a number of the bank, in the drawing or in the list, and that way alone is lit.
(function () {
  'use strict';
  var bank = document.querySelector('.print.bank'), list = document.querySelector('.walk'), now = '';
  function walk(n) {
    now = now === n ? '' : n;
    bank.classList.toggle('one', !!now);
    Array.prototype.forEach.call(document.querySelectorAll('.bank [data-n], .walk [data-n]'), function (x) {
      x.classList.toggle('on', x.getAttribute('data-n') === now);
      if (x.hasAttribute('aria-pressed')) x.setAttribute('aria-pressed', String(x.getAttribute('data-n') === now));
    });
  }
  [bank, list].forEach(function (x) { x.addEventListener('click', function (e) { var b = e.target.closest('button[data-n]'); if (b) walk(b.getAttribute('data-n')); }); });
})();
