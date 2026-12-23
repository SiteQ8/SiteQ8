// The three logs that are off in a new account. Turn one on and its trace is kept: the part of the circle goes into shade, the line under the trace changes, and the count with it.
(function () {
  'use strict';
  var box = document.querySelector('.station'); if (!box) return;
  var count = box.querySelector('.count');
  Array.prototype.forEach.call(box.querySelectorAll('.marks li'), function (li, i) {
    var part = box.querySelector('.okta .p' + (i + 1)), num = box.querySelector('.nums .n' + (i + 1));
    num.classList.toggle('in', li.classList.contains('in'));
    var b = li.querySelector('button'); if (!b) return;
    b.hidden = false;
    b.addEventListener('click', function () {
      var on = b.getAttribute('aria-checked') !== 'true';
      b.setAttribute('aria-checked', on);
      li.className = on ? 'in' : 'out'; part.classList.toggle('in', on); num.classList.toggle('in', on);
      li.querySelector('.kept').hidden = !on; li.querySelector('.lost').hidden = on;
      var n = box.querySelectorAll('.okta .in').length;
      count.innerHTML = box.getAttribute('data-count').replace('{n}', n) + (n === 8 ? '<span>' + box.getAttribute('data-full') + '</span>' : '');
    });
  });
})();
