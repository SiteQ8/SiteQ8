// Takes a fault away or puts it back, and lets the balloon rise to the lowest ceiling that is left. The grades are those that TLSGuard gave for each of the eight cases.
(function () {
  'use strict';
  var shaft = document.querySelector('.shaft'), now = document.querySelector('.now b'), levels = [].slice.call(shaft.querySelectorAll('li'));
  var GRADES = { '000': 'C', '001': 'C', '010': 'C', '011': 'C', '100': 'B', '101': 'B', '110': 'A', '111': 'A+' }, NAMES = ['A+', 'A', 'B', 'C', 'F'];
  function mended(k) { return shaft.querySelector('[data-k=' + k + ']').classList.contains('mended') ? '1' : '0'; }
  function show() {
    var g = GRADES[mended('versions') + mended('certificate') + mended('hsts')], at = NAMES.indexOf(g);
    shaft.style.setProperty('--at', at); shaft.setAttribute('data-at', at); now.textContent = g;
    levels.forEach(function (l, i) { l.classList.toggle('here', i === at); });
  }
  shaft.addEventListener('click', function (e) {
    var b = e.target.closest('button'); if (!b) return;
    b.closest('li').classList.toggle('mended'); show();
  });
})();
