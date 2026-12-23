// The red pen: strikes one line out, because every result was taken with that line alone gone, and says which attack gets through.
(function () {
  'use strict';
  var rows = document.querySelectorAll('.row'), state = document.querySelector('.state'), each = Array.prototype.forEach;
  function show(out) {
    var n = out ? +out.getAttribute('data-through') : 0;
    each.call(rows, function (r) {
      var on = r === out, b = r.querySelector('button');
      r.classList.toggle('out', on);
      r.querySelector('.stops').hidden = on;
      r.querySelector('.went').hidden = !on;
      b.setAttribute('aria-pressed', String(on));
      b.textContent = state.getAttribute(on ? 'data-back' : 'data-strike');
    });
    each.call(state.children, function (s, i) { s.hidden = i !== n; });
    state.classList.toggle('on', n > 0);
  }
  each.call(rows, function (r) {
    function turn() { show(r.classList.contains('out') ? null : r); }
    r.querySelector('button').hidden = false;
    r.querySelector('button').addEventListener('click', turn);
    r.querySelector('pre').addEventListener('click', function () { if (!String(window.getSelection())) turn(); });
  });
})();
