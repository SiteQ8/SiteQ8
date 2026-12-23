// The fridge: press a bottle and its card is written. Where the shelves stand in one column the card opens under the shelf of the bottle.
(function () {
  'use strict';
  var cold = document.getElementById('cold'), card = document.getElementById('card'), fridge = cold.querySelector('.fridge');
  var says = JSON.parse(cold.getAttribute('data-st')), narrow = window.matchMedia('(max-width: 1000px)');
  function put(sel, text) { card.querySelector(sel).textContent = text; }
  function place() {
    var b = fridge.querySelector('[aria-pressed=true]'), y = b.getBoundingClientRect().top;
    if (narrow.matches) b.closest('.shelf').after(card); else fridge.after(card);
    return b.getBoundingClientRect().top - y;
  }
  fridge.addEventListener('click', function (e) {
    var b = e.target.closest('button');
    if (!b) return;
    fridge.querySelector('[aria-pressed=true]').setAttribute('aria-pressed', 'false');
    b.setAttribute('aria-pressed', 'true');
    put('.nm', b.getAttribute('data-n'));
    put('.dt span', b.getAttribute('data-d'));
    put('.dt .st', says[b.getAttribute('data-s')]);
    put('.tx', b.getAttribute('data-t'));
    var at = card.querySelector('.at'), url = b.getAttribute('data-u'), a;
    at.textContent = url ? '' : b.getAttribute('data-w');
    if (url) {
      a = document.createElement('a');
      a.href = url;
      a.textContent = b.getAttribute('data-w');
      at.appendChild(a);
    }
    window.scrollBy(0, place());
  });
  narrow.addEventListener('change', place);
  place();
})();
