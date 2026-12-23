// Two parts are chosen from the lists. The answer that was worked out from the policies stands beside them, and the drawing shows only those two.
(function () {
  'use strict';
  var box = document.querySelector('.asks'), plan = document.querySelector('.plan'); if (!box) return;
  var form = box.querySelector('form'), from = document.getElementById('from'), to = document.getElementById('to'), said = box.querySelector('.said'), before = [from.value, to.value], touched = false;
  function show() {
    var a = from.value, b = to.value, answer;
    if (a === b) { if (a === before[0]) from.value = before[1]; else to.value = before[0]; a = from.value; b = to.value; }
    before = [a, b]; answer = box.querySelector('[data-p="' + a + ' ' + b + '"]');
    said.className = 'said ' + answer.className; said.innerHTML = answer.innerHTML;
    if (!touched) return;
    plan.classList.add('live');
    [].forEach.call(plan.querySelectorAll('svg [data-n]'), function (n) { var id = n.getAttribute('data-n'); n.classList.toggle('dim', id !== a && id !== b); });
    [].forEach.call(plan.querySelectorAll('svg [data-e]'), function (n) { var on = n.getAttribute('data-e') === a + ' ' + b; n.classList.toggle('dim', !on); n.classList.toggle('lit', on); });
  }
  form.hidden = false; show();
  form.addEventListener('change', function () { touched = true; show(); });
  form.addEventListener('submit', function (e) { e.preventDefault(); });
})();
