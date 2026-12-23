// The word true in "let maskOutput = true" is a switch: the pack hides the middle of a number, and without that its own answer is one more copy of it.
(function () {
  'use strict';
  var b = document.getElementById('mask'), list = document.getElementById('list'), own = document.getElementById('own');
  if (!b || !own) return;
  var say = [own.textContent, own.getAttribute('data-off')];
  b.disabled = false;
  b.addEventListener('click', function () {
    var on = b.getAttribute('aria-pressed') !== 'true';
    b.setAttribute('aria-pressed', String(on));
    b.textContent = String(on);
    list.classList.toggle('shown', !on);
    own.textContent = say[on ? 0 : 1];
  });
})();
