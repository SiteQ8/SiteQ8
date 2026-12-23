// The ten flaws that are still open go under the line, or out of it again, and the month is worked out anew.
(function () {
  'use strict';
  var m = document.getElementById('month'); if (!m) return;
  var button = m.querySelector('button'), out = m.querySelector('output'), under = m.querySelector('[data-a]'), said = document.createElement('p'), run;
  said.className = 'sr'; said.setAttribute('role', 'status'); m.appendChild(said); button.hidden = false;
  button.addEventListener('click', function () {
    var all = m.classList.toggle('all'), v = parseInt(out.textContent, 10), n = +(all ? under.dataset.b : under.dataset.a), to = Math.round(26 / n * 100);
    button.textContent = all ? m.dataset.un : m.dataset.do; under.textContent = n; clearInterval(run); said.textContent = '26 / ' + n + ' = ' + to + '%';
    if (matchMedia('(prefers-reduced-motion: reduce)').matches) { out.textContent = to + '%'; return; }
    run = setInterval(function () { v += v < to ? 1 : -1; out.textContent = v + '%'; if (v === to) clearInterval(run); }, 28);
  });
})();
