// Opens the chosen tool of CyberSec Toolkit under the list of names. The address keeps the choice, so cybersec-toolkit/#wireshark opens at Wireshark.
(function () {
  'use strict';
  var all = TOOLS[document.documentElement.lang] || TOOLS.en, box = document.getElementById('entry'); if (!box) return;
  var names = [].slice.call(document.querySelectorAll('[data-t]')), at = function (s) { return box.querySelector(s); };
  function fill(list, words) { list.textContent = ''; words.forEach(function (x) { var li = document.createElement('li'); li.textContent = x; list.appendChild(li); }); }
  function show(id) {
    var t = all[id]; at('h3').textContent = t.n; at('.what').textContent = t.w; fill(at('.tries'), t.t); fill(at('.rules'), t.r);
    var to = at('.to'); to.textContent = ''; t.l.forEach(function (l) { var a = document.createElement('a'); a.href = l[1]; a.textContent = l[0]; to.appendChild(a); to.appendChild(document.createTextNode(' ')); });
    at('.also').textContent = t.o; at('.also').hidden = !t.o;
    names.forEach(function (b) { b.setAttribute('aria-pressed', b.getAttribute('data-t') === id ? 'true' : 'false'); });
  }
  names.forEach(function (b) {
    b.addEventListener('click', function () {
      show(b.getAttribute('data-t')); history.replaceState(null, '', '#' + b.getAttribute('data-t'));
      if (box.getBoundingClientRect().top > window.innerHeight * .6) box.scrollIntoView({ block: 'start' });
    });
  });
  var asked = location.hash.slice(1); if (Object.prototype.hasOwnProperty.call(all, asked)) { show(asked); box.scrollIntoView({ block: 'center' }); }
})();
