// The question and its film, the search in the list, and what is new from the hourly list of repositories.
(function () {
  'use strict';
  var doc = document;
  var ar = doc.documentElement.lang === 'ar';
  var up = ar ? '../' : '';
  var all = function (q, n) { return Array.prototype.slice.call((n || doc).querySelectorAll(q)); };
  var is = function (q) { return !!window.matchMedia && matchMedia(q).matches; };

  // the address of the old Arabic page
  if (!ar && /[?&]lang=ar\b/.test(location.search)) { location.replace('ar/' + location.hash); return; }

  /* ---------- the question and its film ---------- */
  var film = doc.querySelector('.screen video');
  var hold = doc.querySelector('.hold');
  var now = doc.getElementById('now');
  var asks = all('.qs button');
  var calm = is('(prefers-reduced-motion: reduce)') || !!(navigator.connection && navigator.connection.saveData);
  var at = 0;
  var chosen = false;   // once the visitor has picked a question the films stop moving on by themselves
  var paused = calm;
  var seen = false;
  var file = function (i) { return film.getAttribute('data-up') + asks[i].getAttribute('data-f') + (is('(max-width: 760px)') ? '-phone' : ''); };
  function label() {
    hold.classList.toggle('off', film.paused);
    hold.setAttribute('aria-label', hold.getAttribute(film.paused ? 'data-play' : 'data-stop'));
  }
  function run() {
    if (film.getAttribute('src') !== file(at) + '.mp4') { film.src = file(at) + '.mp4'; }
    var going = film.play();
    if (going && going.catch) going.catch(function () { label(); });
  }
  function pick(i) {
    asks[at].removeAttribute('aria-current');
    asks[at].style.removeProperty('--p');
    at = i;
    asks[at].setAttribute('aria-current', 'true');
    now.textContent = '';
    now.appendChild(asks[at].parentNode.querySelector('template').content.cloneNode(true));
    film.poster = file(at) + '.jpg';
    film.removeAttribute('src');
    film.load();
    if (!paused) run();
    label();
  }
  (function line() {
    if (film.duration && !film.paused) asks[at].style.setProperty('--p', film.currentTime / film.duration);
    window.requestAnimationFrame(line);
  })();
  film.addEventListener('play', label);
  film.addEventListener('pause', label);
  film.addEventListener('ended', function () { if (chosen) run(); else pick((at + 1) % asks.length); });
  hold.addEventListener('click', function () { paused = !film.paused; if (paused) film.pause(); else run(); });
  asks.forEach(function (b, i) {
    b.addEventListener('click', function () {
      chosen = true;
      paused = false;
      now.setAttribute('aria-live', 'polite');
      pick(i);
      if (is('(max-width: 760px)')) film.parentNode.scrollIntoView({ block: 'start', behavior: calm ? 'auto' : 'smooth' });
    });
  });
  film.poster = file(0) + '.jpg';
  if (window.IntersectionObserver) new IntersectionObserver(function (got) {
    seen = got[got.length - 1].isIntersecting;
    if (paused) return;
    if (seen) run(); else film.pause();
  }, { threshold: .2 }).observe(film);
  label();

  /* ---------- search ---------- */
  var box = doc.getElementById('find');
  var plain = function (s) { return s.toLowerCase().replace(/[\u064B-\u0652\u0640]/g, '').replace(/[أإآ]/g, 'ا').replace(/ة/g, 'ه').replace(/ى/g, 'ي'); };
  box.addEventListener('input', function () {
    // شهادة finds شهادات too, and الشهادات the same
    var words = plain(box.value).split(/\s+/).filter(Boolean).map(function (w) { return w.length > 3 ? w.replace(/^ال/, '').replace(/(ه|ات)$/, '') : w; });
    doc.getElementById('tools').classList.toggle('looking', words.length > 0);
    var shown = 0;
    all('.group').forEach(function (g) {
      var here = 0;
      all('li', g).forEach(function (li) {
        if (li.plain === undefined) li.plain = plain(li.getAttribute('data-w'));
        var on = words.every(function (w) { return /^[a-z0-9]{1,3}$/.test(w) ? (' ' + li.plain + ' ').indexOf(' ' + w + ' ') >= 0 : li.plain.indexOf(w) >= 0; });   // CIS is not CISO
        li.hidden = !on;
        here += on;
      });
      g.hidden = !here;
      shown += here;
    });
    doc.getElementById('none').hidden = shown > 0;
  });

  // on a phone a subject opens with its first six tools
  var place = doc.getElementById('fresh');
  if (is('(max-width: 760px)')) all('.group').forEach(function (g) {
    if (all('li', g).length < 8) return;
    g.classList.add('short');
    var b = doc.createElement('button');
    b.type = 'button';
    b.className = 'rest';
    b.textContent = place.getAttribute('data-more');
    b.addEventListener('click', function () { g.classList.remove('short'); b.remove(); });
    g.appendChild(b);
  });

  /* ---------- a repository made after the list was printed shows by itself, with its own description ---------- */
  var make = function (tag, text, href) { var n = doc.createElement(tag); if (text) n.textContent = text; if (href) n.href = href; return n; };
  if (!window.fetch) return;
  Promise.all(['repos.json', 'tools.json'].map(function (f) { return fetch(up + 'assets/' + f).then(function (r) { return r.json(); }); })).then(function (got) {
    var known = {};
    got[1].tools.forEach(function (t) { known[t.repo] = true; });
    var fresh = got[0].repos.filter(function (r) { return !r.fork && !known[r.name] && r.created.slice(0, 10) > got[1].at; });
    if (!fresh.length) return;
    var g = make('section');
    g.className = 'group';
    g.appendChild(make('h3', place.getAttribute('data-title')));
    var ul = g.appendChild(make('ul'));
    fresh.sort(function (a, b) { return b.created < a.created ? -1 : 1; }).forEach(function (r) {
      var li = make('li');
      li.setAttribute('data-w', r.name + ' ' + (r.description || ''));
      var tile = make('span', r.name[0].toUpperCase());
      tile.className = 'letter';
      li.appendChild(tile);
      var d = li.appendChild(make('div'));
      d.appendChild(make('h4')).appendChild(make('a', r.name, r.homepage || r.url));
      d.appendChild(make('p', r.description || ''));
      var go = d.appendChild(make('p'));
      go.className = 'go';
      go.appendChild(make('a', place.getAttribute('data-code'), r.url));
      ul.appendChild(li);
    });
    place.appendChild(g);
  }).catch(function () { /* the page keeps the list it was printed with */ });
})();
