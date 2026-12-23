// Two names are chosen, by the lists or in the squares, and the answer that was worked out from the policies stands beside them.
(function () {
  'use strict';
  var play = document.querySelector('.play'), form = play.querySelector('form'), from = document.getElementById('from'), to = document.getElementById('to');
  var said = play.querySelector('.said'), why = said.querySelector('.why'), before = [from.value, to.value], turn = 'from';
  function find(a, b) { return play.querySelector('#answers [data-p="' + a + ' ' + b + '"]'); }
  function show() {
    var a = from.value, b = to.value, answer;
    if (a === b) { if (a === before[0]) from.value = before[1]; else to.value = before[0]; a = from.value; b = to.value; }
    before = [a, b]; answer = find(a, b);
    said.className = 'said ' + answer.className; why.innerHTML = answer.innerHTML;
    [].forEach.call(play.querySelectorAll('.grid i'), function (c) { c.classList.toggle('from', c.classList.contains('w-' + a)); c.classList.toggle('to', c.classList.contains('w-' + b)); });
  }
  play.classList.add('live'); form.hidden = false; show();
  form.addEventListener('change', show); form.addEventListener('submit', function (e) { e.preventDefault(); });
  play.querySelector('.grid').addEventListener('click', function (e) {
    var c = e.target.closest('i'), names; if (!c) return;
    names = [].filter.call(c.classList, function (k) { return k.indexOf('w-') === 0; }).map(function (k) { return k.slice(2); });
    if (names.length === 2) { if (find(names[0], names[1]).className !== 'yes') names.reverse(); from.value = names[0]; to.value = names[1]; turn = 'from'; }
    else if (turn === 'from') { from.value = names[0]; turn = 'to'; } else { to.value = names[0]; turn = 'from'; }
    show();
  });
})();
