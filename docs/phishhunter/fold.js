// Folds the box and lays it out flat again. The tabs show only while it lies flat.
(function () {
  'use strict';
  var box = document.querySelector('.box'), b = document.querySelector('.fold'), wait;
  if (!box || !b) return;
  var calm = matchMedia('(prefers-reduced-motion: reduce)').matches;
  b.hidden = false;
  b.addEventListener('click', function () {
    var shut = box.classList.toggle('shut');
    b.textContent = b.getAttribute(shut ? 'data-open' : 'data-shut');
    clearTimeout(wait);
    box.classList.remove('flat');
    if (!shut) wait = setTimeout(function () { box.classList.add('flat'); }, calm ? 0 : 1500);
  });
})();
