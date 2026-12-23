// Gives what is typed to the rules of the bot, in this page, and sticks the signs they find on it one after the other.
(function () {
  'use strict';
  // what the rules call a sign, what stands on its sticker in English and in Arabic, and its name in Arabic
  var SIGNS = [["cyr", "^Cyrillic letters in the link", "not an a", "ليس a", "حروف روسية تشبه الحروف الإنجليزية"], ["near", "^(?:One letter|Two letters) away from the brand (.+)", "l or 1", "l أم 1", "حرف أو حرفان بينه وبين اسم علامة معروفة"], ["brand", "^The brand (.+) inside a longer name", "brand-pay", "brand-pay", "اسم علامة معروفة داخل اسم أطول"], ["ip", "^An IP address where a name should be", "192.0.2.7", "192.0.2.7", "عنوان رقمي مكان الاسم"], ["end", "^The ending (\\.\\S+)", ".tk .top", ".tk .top", "نهاية من سبع عشرة يكثر منها المحتالون"], ["at", "^An @ sign in the link", "@", "@", "علامة @ في الرابط"], ["word", "^A word such as login or verify in the link", "login", "login", "كلمة مثل login أو verify في الرابط"], ["enc", "^Encoded characters in the name of the host", "%2F", "%2F", "حروف مرمزة في اسم الموقع"], ["ascii", "^Letters outside ASCII in the link", "é", "é", "حروف من خارج الأبجدية الإنجليزية"], ["sub", "^(\\d+) levels of subdomain", "a.b.c.", "a.b.c.", "ثلاثة أسماء فرعية أو أكثر قبل الموقع"], ["hyph", "^Many hyphens in the name", "a-b-c", "a-b-c", "شرطات كثيرة في الاسم"], ["long", "^A very long part in the link", "looooong", "looooong", "جزء طويل جدا في الرابط"], ["lure", "^A word such as prize or gift in the link", "gift", "gift", "كلمة إغراء مثل prize أو gift"], ["short", "^A link shortener", "tiny link", "رابط قصير", "رابط من خدمة اختصار"], ["php", "^A server script with parameters", ".php?", ".php?", "صفحة مثل .php تتبعها بيانات"], ["card", "^Asks for a card number", "Card no.", "رقم البطاقة", "يطلب منك رقم البطاقة"], ["ssn", "^Asks for a social security number", "SSN", "SSN", "يطلب رقم الضمان الاجتماعي"], ["bank", "^Asks for bank details", "Bank details", "بيانات البنك", "يطلب بيانات حسابك في البنك"], ["susp", "^Says the account is suspended", "Suspended", "موقوف", "يقول إن حسابك موقوف"], ["exp", "^Says the password expires", "Expires", "تنتهي اليوم", "يقول إن كلمة مرورك ستنتهي"], ["won", "^Says you have won", "You won!", "ربحت!", "يقول إنك ربحت"], ["urg", "^Presses for urgent action", "Urgent!", "عاجل!", "يستعجلك لتفعل شيئا"], ["click", "^Presses for an immediate click", "Click now", "اضغط الآن", "يستعجلك لتضغط"], ["sign", "^Asks you to sign in through a link", "Sign in here", "ادخل من هنا", "يدعوك إلى الدخول من رابط"], ["who", "^Asks you to confirm who you are", "Who are you?", "أثبت هويتك", "يطلب منك إثبات هويتك"], ["dear", "^Dear customer, with no name", "Dear customer", "عزيزي العميل", "يناديك عميلا ولا يعرف اسمك"], ["share", "^Reminder not to share the password", "Do not share", "لا تشاركها", "يذكرك بألا تعطي كلمة مرورك أحدا"], ["own", "^“(.*)” from your own list, (\\w+)", "your own", "من عندك", "عبارة من قائمتك"], ["in", "^The link inside it: (.*)", "link", "رابط", "الرابط الذي في الرسالة، بستين في المئة من درجته"], ["ok", "^The site is on the allowlist", "allowed", "مسموح", "الموقع في قائمة المواقع المسموح بها"]];
  var form = document.querySelector('.try form'), say = document.getElementById('say'), box = document.querySelector('.answer');
  if (!form || !window.PhishBOT) return;
  var ar = document.documentElement.lang === 'ar', calm = matchMedia('(prefers-reduced-motion: reduce)').matches;
  var said = box.querySelector('.said'), got = box.querySelector('.got'), end = box.querySelector('.end'), more = box.querySelector('.more');
  var word = end.querySelector('.st'), num = end.querySelector('strong'), waits = [];

  function el(tag, cls, text) { var n = document.createElement(tag); if (cls) n.className = cls; if (text) n.textContent = text; return n; }
  function tone(p) { return p > 30 ? 'c35' : p > 25 ? 'c30' : p > 20 ? 'c25' : p > 15 ? 'c20' : p > 10 ? 'c15' : 'c10'; }
  function size(g) { return g.length < 4 ? 'z1' : g.length < 9 ? 'z2' : g.length < 14 ? 'z3' : 'z4'; }
  // the piece of the link that earned the points, when it can be shown
  function piece(s, m, text) {
    if (s[0] === 'ip') return (/\d+(\.\d+){3}/.exec(text) || [s[ar ? 3 : 2]])[0];
    if (s[0] === 'word' || s[0] === 'lure') { var list = PhishBOT.words[s[0] === 'word' ? 'SENSITIVE' : 'LURES'], low = text.toLowerCase(); return list.filter(function (w) { return low.indexOf(w) > -1; }).sort(function (a, b) { return b.length - a.length; })[0] || s[ar ? 3 : 2]; }
    if (s[0] === 'end' || s[0] === 'brand' || s[0] === 'own') return m[1];
    return s[ar ? 3 : 2];
  }
  function name(node, text) {
    text.split(/((?:\.php|login|verify|prize|gift|@)(?![\w-]))/).forEach(function (t, i) { if (i % 2) { var c = el('code', '', t); c.dir = 'ltr'; node.append(c); } else node.append(t); });
  }
  function sticker(s, i, text) {
    var m = null, k = SIGNS.filter(function (x) { return (m = m || new RegExp(x[1]).exec(s.signal)) && new RegExp(x[1]).test(s.signal); })[0] || ['', '', '!', '!', s.signal];
    var g = piece(k, m, text), li = el('li', tone(s.score)), b = el('b', 'st ' + size(g) + ' t' + i % 6, g), w = el('span');
    if (!/[\u0621-\u064a]/.test(g)) b.dir = 'ltr';
    w.append(el('strong', '', '+' + s.score), ' ');
    if (ar) name(w, k[4]); else w.append(k[0] === 'in' ? 'The link inside it' : s.signal);
    li.append(b, w);
    return li;
  }
  // the text, and in a link the pieces that earned points underlined in the colour of their stickers
  function show(text, r) {
    var cuts = [], at = 0;
    said.textContent = '';
    if (r.inputType === 'url') r.signals.forEach(function (s) {
      var k = SIGNS.filter(function (x) { return new RegExp(x[1]).test(s.signal); })[0]; if (!k) return;
      var p = k[0] === 'at' ? '@' : k[0] === 'php' ? (/\.(php|aspx?|cfm|cgi)\?/i.exec(text) || [''])[0] : /^(ip|word|lure|end)$/.test(k[0]) ? piece(k, new RegExp(k[1]).exec(s.signal), text) : '';
      var i = p ? text.toLowerCase().indexOf(p.toLowerCase()) : -1; if (i > -1) cuts.push([i, i + p.length, tone(s.score)]);
    });
    cuts.sort(function (a, b) { return a[0] - b[0]; }).forEach(function (c) { if (c[0] < at) return; said.append(text.slice(at, c[0]), el('mark', c[2], text.slice(c[0], c[1]))); at = c[1]; });
    said.append(text.slice(at));
  }
  function send(text) {
    text = text.trim();
    if (!text) { say.focus(); return; }
    waits.forEach(clearTimeout); waits = [];
    var r = PhishBOT.detect(text), sum = 0;
    box.setAttribute('aria-busy', 'true');
    show(text.length > 280 ? text.slice(0, 280) + '…' : text, r);
    said.dir = r.inputType === 'url' ? 'ltr' : 'auto';
    said.classList.toggle('words', r.inputType !== 'url');
    got.textContent = ''; more.textContent = ''; more.hidden = true; end.classList.add('wait');
    function later(f, ms) { if (calm) f(); else waits.push(setTimeout(f, ms)); }
    r.signals.forEach(function (s, i) { later(function () { got.append(sticker(s, i, text)); sum += s.score; num.textContent = Math.min(100, sum); }, 160 + i * 280); });
    later(function () {
      word.textContent = box.getAttribute('data-' + r.verdict);
      word.className = 'st ' + (r.verdict === 'phishing' ? 'c35' : r.verdict === 'suspicious' ? 'c30' : 'c0');
      num.textContent = r.score; end.classList.remove('wait');
      if (!r.score && r.signals.length === 0) {
        var arabic = /[\u0621-\u064a]/.test(text); more.hidden = false; more.append(box.getAttribute(arabic ? 'data-arab' : 'data-none'));
        if (/تم إيقاف حسابك/.test(text)) { var b = el('button', '', box.getAttribute('data-add')); b.type = 'button'; b.addEventListener('click', function () { PhishBOT.add('تم إيقاف حسابك', 'critical'); send(text); }); more.append(' ', b); }
      }
      box.setAttribute('aria-busy', 'false');
    }, 260 + r.signals.length * 280);
  }
  form.addEventListener('submit', function (e) { e.preventDefault(); send(say.value); });
  say.addEventListener('keydown', function (e) { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); send(say.value); } });
  document.querySelector('.eg').addEventListener('click', function (e) { var t = e.target.getAttribute('data-t'); if (t) { say.value = t; send(t); } });
})();
