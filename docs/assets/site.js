// Search in the list, the name of a mark in the wall, and what is new from the hourly list of repositories.
(function () {
  'use strict';
  var doc = document;
  var ar = doc.documentElement.lang === 'ar';
  var up = ar ? '../' : '';
  var all = function (q, n) { return Array.prototype.slice.call((n || doc).querySelectorAll(q)); };

  // the address of the old Arabic page
  if (!ar && /[?&]lang=ar\b/.test(location.search)) { location.replace('ar/' + location.hash); return; }

  /* ---------- search ---------- */
  var box = doc.getElementById('find');
  var plain = function (s) { return s.toLowerCase().replace(/[\u064B-\u0652\u0640]/g, '').replace(/[أإآ]/g, 'ا').replace(/ة/g, 'ه').replace(/ى/g, 'ي'); };
  function look() {
    var words = plain(box.value).split(/\s+/).filter(Boolean);
    doc.getElementById('tools').classList.toggle('looking', words.length > 0);
    var shown = 0;
    all('.group').forEach(function (g) {
      var here = 0;
      all('li', g).forEach(function (li) {
        if (li.plain === undefined) li.plain = plain(li.getAttribute('data-w'));
        var on = words.every(function (w) { return li.plain.indexOf(w) >= 0; });
        li.hidden = !on;
        here += on;
      });
      g.hidden = !here;
      shown += here;
    });
    doc.getElementById('none').hidden = shown > 0;
  }
  box.addEventListener('input', look);

  // on a phone a subject opens with its first six tools
  if (window.matchMedia && matchMedia('(max-width: 760px)').matches) all('.group').forEach(function (g) {
    var rest = all('li', g).length - 6;
    if (rest < 2) return;
    g.classList.add('short');
    var b = doc.createElement('button');
    b.type = 'button';
    b.className = 'rest';
    b.textContent = ar ? 'بقية أدوات الموضوع، وعددها ' + rest : 'Show the other ' + rest;
    b.addEventListener('click', function () { g.classList.remove('short'); b.remove(); });
    g.appendChild(b);
  });

  /* ---------- the wall ---------- */
  var say = doc.querySelector('.wall-say');
  var wall = doc.getElementById('wall');
  wall.addEventListener('pointerover', function (e) {
    var a = e.target.closest('a[data-n]');
    if (!a) return;
    say.textContent = '';
    say.appendChild(doc.createElement('b')).textContent = a.getAttribute('data-n');
    say.appendChild(doc.createTextNode((ar ? '، ' : ': ') + a.getAttribute('data-p')));
  });
  wall.addEventListener('pointerleave', function () { say.textContent = say.getAttribute('data-rest'); });

  /* ---------- what is new ---------- */
  var MONTHS = ar ? ['يناير', 'فبراير', 'مارس', 'أبريل', 'مايو', 'يونيو', 'يوليو', 'أغسطس', 'سبتمبر', 'أكتوبر', 'نوفمبر', 'ديسمبر']
    : ['January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December'];
  var day = function (iso) { var d = iso.slice(0, 10).split('-'); return +d[2] + ' ' + MONTHS[+d[1] - 1] + ' ' + d[0]; };
  var make = function (tag, text, href) { var n = doc.createElement(tag); if (text) n.textContent = text; if (href) n.href = href; return n; };
  if (!window.fetch) return;
  Promise.all(['repos.json', 'tools.json'].map(function (f) { return fetch(up + 'assets/' + f).then(function (r) { return r.json(); }); })).then(function (got) {
    var repos = got[0].repos.filter(function (r) { return !r.fork; });
    var tools = {};
    got[1].tools.forEach(function (t) { tools[t.repo] = t; });

    var list = doc.getElementById('recent');
    list.textContent = '';
    repos.filter(function (r) { return tools[r.name]; }).sort(function (a, b) { return b.pushed < a.pushed ? -1 : 1; }).slice(0, 8).forEach(function (r) {
      var t = tools[r.name];
      var li = make('li');
      var name = t.name[ar ? 'ar' : 'en'] || t.name.en;
      var a = li.appendChild(make('a', name, t.site || r.url));
      if (ar && !/[\u0600-\u06ff]/.test(name)) a.dir = 'ltr';
      li.appendChild(make('time', day(r.pushed))).dateTime = r.pushed.slice(0, 10);
      list.appendChild(li);
    });

    // a repository made after the list was printed shows by itself, with its own description
    var fresh = repos.filter(function (r) { return !tools[r.name] && r.created.slice(0, 10) > got[1].at; });
    if (!fresh.length) return;
    var place = doc.getElementById('fresh');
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
