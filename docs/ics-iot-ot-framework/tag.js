// The last field of the tag is empty until somebody signs for operations. Then the pen writes, the stamp falls and the lock opens. Without this script the tag stands signed.
(function () {
  'use strict';
  var tag = document.querySelector('.tag'), put = document.querySelector('.put'), said = document.querySelector('.said'); if (!tag || !put) return;
  tag.classList.add('wait'); tag.classList.remove('signed'); put.hidden = false; void tag.offsetWidth; tag.classList.remove('wait');
  put.addEventListener('click', function () { tag.classList.add('signed'); put.hidden = true; said.textContent = said.getAttribute('data-said'); said.tabIndex = -1; said.focus({ preventScroll: true }); });
})();
