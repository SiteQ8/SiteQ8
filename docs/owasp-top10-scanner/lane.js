// The lane: rolls the first ball again, and takes a pin down for every box you tick with the second one.
(function () {
  'use strict';
  var lane = document.querySelector('.lane'), mine = lane.querySelector('.mine'), roll = document.querySelector('button.roll'), second = lane.querySelector('.second'), rack = document.querySelector('.rack');
  var boxes = document.querySelectorAll('.frame input'), each = Array.prototype.forEach;
  var calm = window.matchMedia && matchMedia('(prefers-reduced-motion: reduce)').matches;

  // the second box of the frame says how many fell, and a slash when nothing is left standing
  function count() {
    var n = 0;
    each.call(boxes, function (b) { lane.classList.toggle('t' + b.value, b.checked); rack.classList.toggle('t' + b.value, b.checked); if (b.checked) n++; });
    second.textContent = n && n < 4 ? n : '';
    each.call(document.querySelectorAll('.done p'), function (p, i) { p.hidden = i !== n; });
  }
  each.call(boxes, function (b) { b.checked = false; b.addEventListener('change', count); });
  count();

  var busy = false;
  roll.hidden = false;
  roll.addEventListener('click', function () {
    if (busy) return;
    busy = true;
    lane.classList.add('up');
    setTimeout(function () { mine.classList.add('roll'); }, calm ? 0 : 650);
    setTimeout(function () { lane.classList.remove('up'); }, calm ? 900 : 1190);
    setTimeout(function () { mine.classList.add('gone'); mine.classList.remove('roll'); }, calm ? 900 : 1800);
    setTimeout(function () { mine.classList.remove('gone'); busy = false; }, calm ? 950 : 2150);
  });

  // the line you are reading and its pin
  each.call(document.querySelectorAll('.list [data-n]'), function (row) {
    var pin = lane.querySelector('.p' + row.getAttribute('data-n'));
    function on() { pin.classList.add('hot'); }
    function off() { pin.classList.remove('hot'); }
    row.addEventListener('pointerenter', on); row.addEventListener('pointerleave', off);
    row.addEventListener('focusin', on); row.addEventListener('focusout', off);
  });
})();
