// Takes one check at a time out of the path, because every result was measured with that check alone gone, and says which attack gets through.
(function () {
  'use strict';
  var checks = [].slice.call(document.querySelectorAll('.check')), state = document.querySelector('.state25');
  function show(out) {
    var n = out ? +out.getAttribute('data-through') : 0;
    checks.forEach(function (c) {
      var on = c === out, b = c.querySelector('button'), got = c.querySelector('.got');
      c.classList.toggle('out', on); c.querySelector('.stops').hidden = on; c.querySelector('.went').hidden = !on;
      if (got) got.hidden = !on;
      b.setAttribute('aria-pressed', String(on)); b.textContent = state.getAttribute(on ? 'data-back' : 'data-strike');
    });
    [].forEach.call(state.children, function (s, i) { s.hidden = i !== n; });
    state.classList.toggle('bad', n > 0);
  }
  checks.forEach(function (c) {
    var b = c.querySelector('button'); b.hidden = false;
    b.addEventListener('click', function () { show(c.classList.contains('out') ? null : c); });
  });
})();
