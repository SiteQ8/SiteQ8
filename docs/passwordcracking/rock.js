// The rock answers the way a small login in the lab did: 401 no, 200 it opens, 429 not listening. The delay after a wrong word is 1, 2, 4, 8, 16 and then 30 seconds, and the visitor really waits.
(function () {
  'use strict';
  var cave = document.querySelector('.cave'), says = cave.querySelector('.rock p'), T = says.dataset, RIGHT = 'sesame';
  var sacks = Array.prototype.slice.call(cave.querySelectorAll('.sacks button')), guards = Array.prototype.slice.call(cave.querySelectorAll('input'));
  var guard = 'none', wrong = 0, waited = 0, left = 0, clock = null, open = false;
  var calm = window.matchMedia && matchMedia('(prefers-reduced-motion: reduce)').matches;
  function secs(n) { return (n === 1 ? T.s1 : n === 2 ? T.s2 : n < 11 ? T.sf : T.sm).replace('{n}', n); }
  function say(k, w, n) { says.textContent = T[k].replace('{w}', w || '').replace('{n}', n ? secs(n) : ''); }
  function reset(k) { clearInterval(clock); says.setAttribute('aria-live', 'polite'); wrong = waited = left = 0; open = false; cave.classList.remove('open', 'deaf'); sacks.forEach(function (b) { b.removeAttribute('data-code'); }); if (k) say(k); }
  function wait(w) {
    left = Math.min(30, Math.pow(2, wrong - 1)); waited += left; cave.classList.add('deaf'); say('wait', w, left);
    clock = setInterval(function () {               // the seconds are for the eye, a screen reader hears the first line and the last
      left -= 1; says.setAttribute('aria-live', left > 0 ? 'off' : 'polite');
      if (left > 0) say('wait', w, left); else { clearInterval(clock); cave.classList.remove('deaf'); say('again'); }
    }, 1000);
  }
  function press(b) {
    var w = b.lastElementChild.textContent, right = b.dataset.w === RIGHT, code = 401;
    if (open) reset();
    if (guard === 'delay' && left > 0) { say('early', w, left); return; }
    if (guard === 'lock' && wrong >= 3) { code = 429; say(right ? 'deafright' : 'deaf'); }
    else if (right && guard === 'second') say('half');
    else if (right) { code = 200; open = true; cave.classList.add('open'); say(guard === 'delay' && waited ? 'late' : 'opens', w, waited); }
    else {
      wrong += 1;
      if (guard === 'delay') wait(w);
      else if (guard === 'lock') { say(wrong === 1 ? 'left2' : wrong === 2 ? 'left1' : 'shut', w); if (wrong === 3) cave.classList.add('deaf'); }
      else say('wrong', w);
    }
    b.dataset.code = code;
    var box = says.parentNode.getBoundingClientRect(); if (box.bottom > innerHeight) scrollBy({ top: box.bottom - innerHeight + 12, behavior: calm ? 'auto' : 'smooth' });
  }
  sacks.forEach(function (b) { b.addEventListener('click', function () { press(b); }); });
  guards.forEach(function (g) { g.addEventListener('change', function () { guard = g.value; reset('start'); }); });
  guards[0].checked = true;
})();
