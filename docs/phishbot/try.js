// What is typed goes to the rules of the bot, which run in this page. The answer is written as a plain list: each sign, its points and the sum so far.
(function () {
  'use strict';
  var SIGNS = [["cyr", "^Cyrillic letters in the link", "حروف روسية تشبه الحروف الإنجليزية"], ["near", "^(?:One letter|Two letters) away from the brand (.+)", "حرف أو حرفان بينه وبين اسم علامة معروفة"], ["brand", "^The brand (.+) inside a longer name", "اسم علامة معروفة داخل اسم أطول"], ["ip", "^An IP address where a name should be", "عنوان رقمي مكان الاسم"], ["end", "^The ending (\\.\\S+)", "نهاية من سبع عشرة تكثر في التصيد، مثل .tk و.top"], ["at", "^An @ sign in the link", "علامة @ في الرابط"], ["word", "^A word such as login or verify in the link", "كلمة مثل login أو verify في الرابط"], ["enc", "^Encoded characters in the name of the host", "حروف مرمزة في اسم الموقع"], ["ascii", "^Letters outside ASCII in the link", "حروف من خارج الأبجدية الإنجليزية"], ["sub", "^(\\d+) levels of subdomain", "ثلاثة أسماء فرعية أو أكثر قبل الموقع"], ["hyph", "^Many hyphens in the name", "شرطات كثيرة في الاسم"], ["long", "^A very long part in the link", "جزء طويل جدا في الرابط"], ["lure", "^A word such as prize or gift in the link", "كلمة إغراء مثل prize أو gift"], ["short", "^A link shortener", "رابط من خدمة اختصار"], ["php", "^A server script with parameters", "صفحة مثل .php تتبعها بيانات"], ["card", "^Asks for a card number", "يطلب منك رقم البطاقة"], ["ssn", "^Asks for a social security number", "يطلب رقم الضمان الاجتماعي"], ["bank", "^Asks for bank details", "يطلب بيانات حسابك في البنك"], ["susp", "^Says the account is suspended", "يقول إن حسابك موقوف"], ["exp", "^Says the password expires", "يقول إن كلمة مرورك ستنتهي"], ["won", "^Says you have won", "يقول إنك ربحت"], ["urg", "^Presses for urgent action", "يستعجلك لتفعل شيئا"], ["click", "^Presses for an immediate click", "يستعجلك لتضغط"], ["sign", "^Asks you to sign in through a link", "يدعوك إلى الدخول من رابط"], ["who", "^Asks you to confirm who you are", "يطلب منك إثبات هويتك"], ["dear", "^Dear customer, with no name", "يناديك عميلا ولا يعرف اسمك"], ["share", "^Reminder not to share the password", "يذكرك بألا تعطي كلمة مرورك أحدا"], ["own", "^“(.*)” from your own list, (\\w+)", "عبارة من قائمتك"], ["in", "^The link inside it: (.*)", "الرابط الذي في الرسالة، بستين في المئة من درجته"], ["ok", "^The site is on the allowlist", "الموقع في قائمة المواقع المسموح بها"]];      // what the rules call a sign, and its name in Arabic
  var form = document.querySelector('.try form'), say = document.getElementById('say'), talk = document.querySelector('.talk');
  if (!form || !window.PhishBOT) return;
  var ar = document.documentElement.lang === 'ar', word = function (k) { return talk.getAttribute('data-' + k); };
  var said = talk.querySelector('.said'), why = talk.querySelector('.why'), verdict = talk.querySelector('.verdict'), bars = talk.querySelector('.bars'), zones = talk.querySelectorAll('.zones li'), more = talk.querySelector('.more');

  function el(tag, cls, text) { var n = document.createElement(tag); if (cls) n.className = cls; if (text !== undefined) n.textContent = text; return n; }
  function sign(s) { return SIGNS.filter(function (x) { return new RegExp(x[1]).test(s.signal); })[0]; }
  // the piece of a link that earned the points, when one piece did
  function piece(k, s, text) {
    var low = text.toLowerCase(), list;
    if (k === 'at') return '@';
    if (k === 'ip') return (/\d+(\.\d+){3}/.exec(text) || [''])[0];
    if (k === 'php') return (/\.(php|aspx?|cfm|cgi)\?/i.exec(text) || [''])[0];
    if (k === 'end') return (/(\.\S+)$/.exec(s.signal) || [''])[0];
    if (k === 'word' || k === 'lure') { list = PhishBOT.words[k === 'word' ? 'SENSITIVE' : 'LURES']; return list.filter(function (w) { return low.indexOf(w) > -1; }).sort(function (a, b) { return b.length - a.length; })[0] || ''; }
    return '';
  }
  // a long link breaks before an @ or a ? and after a slash
  function put(node, text) { text.split(/(?=[@?])|(\/(?=\w))/).forEach(function (t) { if (t === undefined) return; if (/^[@?]/.test(t)) node.append(el('wbr')); node.append(t); if (t === '/') node.append(el('wbr')); }); }
  function show(text, r) {
    var cuts = [], at = 0; said.textContent = ''; said.dir = r.inputType === 'url' ? 'ltr' : 'auto'; said.classList.toggle('words', r.inputType !== 'url');
    if (r.inputType === 'url') r.signals.forEach(function (s) { var x = sign(s), p = x ? piece(x[0], s, text) : '', i = p ? text.toLowerCase().indexOf(p.toLowerCase()) : -1; if (i > -1) cuts.push([i, i + p.length]); });
    cuts.sort(function (a, b) { return a[0] - b[0]; }).forEach(function (c) { if (c[0] < at) return; put(said, text.slice(at, c[0])); if (text[c[0]] === '@') said.append(el('wbr')); said.append(el('mark', '', text.slice(c[0], c[1]))); at = c[1]; });
    put(said, text.slice(at));
  }
  // a Latin word inside an Arabic name keeps its own direction
  function name(node, text) { text.split(/((?:\.php|login|verify|prize|gift|@)(?![\w-]))/).forEach(function (t, i) { if (i % 2) { var c = el('code', '', t); c.dir = 'ltr'; node.append(c); } else node.append(t); }); }
  function send(text) {
    text = text.trim(); if (!text) { say.focus(); return; }
    var r = PhishBOT.detect(text), sum = 0, tone = { phishing: 'bad', suspicious: 'warn', clean: 'ok' }[r.verdict];
    show(text.length > 280 ? text.slice(0, 280) + '…' : text, r);
    why.textContent = ''; bars.textContent = ''; more.textContent = ''; more.hidden = true;
    r.signals.forEach(function (s) {
      var x = sign(s), li = el('li'), n = el('span'), before = Math.min(100, sum), seg; sum += s.score;
      if (ar && x) name(n, x[0] === 'own' ? x[2] + ' «' + new RegExp(x[1]).exec(s.signal)[1] + '»' : x[2]); else n.textContent = s.signal;
      li.append(el('b', '', '+' + s.score), n, el('i', '', String(Math.min(100, sum)))); why.append(li);
      if (Math.min(100, sum) > before) { seg = el('li', '', String(s.score)); seg.style.setProperty('width', (Math.min(100, sum) - before) + '%'); bars.append(seg); }
    });
    if (!r.signals.length) { var none = el('li', 'none'); none.append(el('span', '', word('nothing'))); why.append(none); }
    verdict.className = 'verdict ' + tone; verdict.querySelector('b').textContent = word(r.verdict); verdict.querySelector('span').textContent = r.score + ' ' + word('of');
    [].forEach.call(zones, function (z, i) { z.className = i === ['clean', 'suspicious', 'phishing'].indexOf(r.verdict) ? 'on ' + tone : ''; });
    if (!r.score && !r.signals.length) {
      more.hidden = false; more.append(word(/[\u0621-\u064a]/.test(text) ? 'arabic' : 'none'));
      if (/تم إيقاف حسابك/.test(text)) { var b = el('button', 'btn line', word('add')); b.type = 'button'; b.addEventListener('click', function () { PhishBOT.add('تم إيقاف حسابك', 'critical'); send(text); }); more.append(b); }
    }
  }
  form.addEventListener('submit', function (e) { e.preventDefault(); send(say.value); });
  say.addEventListener('keydown', function (e) { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); send(say.value); } });
  document.querySelector('.eg').addEventListener('click', function (e) { var t = e.target.getAttribute('data-t'); if (t) { say.value = t; send(t); } });
})();
