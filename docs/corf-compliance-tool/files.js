// The three files: a tab brings its own sheets forward. The arrow keys walk along the tabs.
(function () {
  'use strict';
  var row = document.querySelector('.tabs'); if (!row) return;
  var tabs = Array.prototype.slice.call(row.querySelectorAll('[role=tab]'));
  function open(t, focus) {
    var held = row.getBoundingClientRect().top <= 1;                    // the tabs are stuck to the top: the reader is far down in a file
    tabs.forEach(function (x) {
      var on = x === t, file = document.getElementById(x.getAttribute('aria-controls'));
      x.setAttribute('aria-selected', String(on)); x.tabIndex = on ? 0 : -1; file.hidden = !on; file.classList.toggle('pulled', on);
    });
    if (focus) t.focus({ preventScroll: true });
    // a shorter file could leave the reader below its end
    if (held) { var file = document.getElementById(t.getAttribute('aria-controls')), end = file.getBoundingClientRect().bottom; if (end < innerHeight * .5) file.scrollIntoView({ block: 'end' }); }
  }
  tabs.forEach(function (t, i) {
    t.addEventListener('click', function () { open(t); });
    t.addEventListener('keydown', function (e) {
      var step = { ArrowRight: 1, ArrowLeft: -1 }[e.key]; if (document.documentElement.dir === 'rtl') step = -step;
      if (e.key === 'Home') open(tabs[0], true); else if (e.key === 'End') open(tabs[tabs.length - 1], true); else if (step) open(tabs[(i + step + tabs.length) % tabs.length], true); else return;
      e.preventDefault();
    });
  });
})();
