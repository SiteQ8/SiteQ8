// Prints the two pages of the site, English at / and Arabic at /ar/, from docs/assets/tools.json and docs/assets/repos.json.
// To add a tool or change its words, edit tools.json and run: node scripts/build.mjs
import { readFileSync, writeFileSync, existsSync, mkdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { join, dirname } from 'node:path';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const read = (p) => JSON.parse(readFileSync(join(root, p), 'utf8'));
const { topics, tools } = read('docs/assets/tools.json');
const { repos } = read('docs/assets/repos.json');
const guide = existsSync(join(root, 'templates/guide.html')) ? readFileSync(join(root, 'templates/guide.html'), 'utf8') : '';
const e = (s) => String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
const SITE = 'https://github.3li.info/';
const own = tools.filter((t) => t.topic !== 'people').length;
const wall = tools.filter((t) => t.mark && !t.book);          // the books have a part of their own

const MONTHS = {
  ar: ['يناير', 'فبراير', 'مارس', 'أبريل', 'مايو', 'يونيو', 'يوليو', 'أغسطس', 'سبتمبر', 'أكتوبر', 'نوفمبر', 'ديسمبر'],
  en: ['January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December'],
};
const day = (iso, L) => { const [y, m, d] = iso.slice(0, 10).split('-'); return `${+d} ${MONTHS[L][m - 1]} ${y}`; };

const PLAYBOOKS = [
  ['incident-response/IR-001-ransomware', 'Ransomware', 'برامج الفدية'],
  ['incident-response/IR-002-bec', 'Business email compromise', 'انتحال البريد المهني'],
  ['threat-hunting/TH-001-lateral-movement', 'Lateral movement', 'التنقل داخل الشبكة'],
  ['vulnerability-management/VM-001-critical-vuln', 'Critical vulnerability', 'الثغرة الحرجة'],
  ['cloud-security/CS-001-azure-ad-compromise', 'Cloud identity compromise', 'اختراق حساب سحابي'],
];

const T = {
  en: {
    title: 'Ali AlEnezi | Cybersecurity tools from Kuwait',
    desc: `The cybersecurity tools of Ali AlEnezi, a senior security architect in Kuwait: frameworks of the Gulf, certificate logs, vulnerabilities, industrial systems, architecture and study, each with its page and its code.`,
    name: 'Ali AlEnezi', skip: 'Skip to the tools', other: 'العربية', otherHref: 'ar/', home: './',
    nav: [['#tools', 'Tools'], ['#books', 'Books'], ['#author', 'About']],
    lead: 'A senior security architect in Kuwait. He builds security tools for the Arabian Gulf and keeps his two textbooks up to date with them.',
    browse: 'Browse the tools', wall: `${wall.length} tools, each with its own mark.`,
    booksH: 'Two books from the same work',
    booksP: 'What the tools measure, follow and record goes into two books: an Arabic reference in 19 chapters and an English textbook in 23.',
    books: [['https://cyberingulf.3li.info/', 'Cybersecurity in the Gulf'], ['https://gulfcyber.3li.info/', 'The Arabic reference']], more: [['https://cyberingulf.3li.info/#research', 'The research behind them'], ['https://cyberingulf.3li.info/tools/', 'The tools, chapter by chapter']],
    booksAlt: 'The two books standing side by side, the English textbook in front and the Arabic reference behind it',
    toolsH: 'The tools', search: 'Search by name or subject', none: 'Nothing matches that. Try a shorter word.', fresh: 'New', about: 'About', page: 'Open', code: 'Code',
    recentH: 'Latest updates', playH: 'Playbooks', playP: 'Step-by-step guides for the first hours of an incident, written to be followed under pressure.',
    researchH: 'Published research',
    research: [['https://www.researchgate.net/publication/384449388', 'Raising the cybersecurity readiness of government bodies in Kuwait by applying the CIS Controls', 'Research paper in Arabic, ResearchGate'], ['https://www.cisecurity.org/insights/white-papers/cis-controls-v8-1-2-worksheet-arabic', 'CIS Controls v8.1.2 Worksheet, Arabic', 'Center for Internet Security, June 2026']],
    role: 'Senior security architect in Kuwait',
    facts: [['Security architecture', 'Leads security architecture at one of the largest financial institutions in Kuwait.'], ['Committees', 'Chairs cybersecurity risk committees in the financial sector in Kuwait and the Arabian Gulf.'], ['Board', 'A former board member of one of the largest information technology companies in Kuwait.'], ['Education', 'Two master’s degrees from Kuwait University, in information technology and in library and information science.']],
    contact: 'Contact', note: 'Disclaimer', notice: 'The tools are independent work by Ali AlEnezi and represent no other body. Tools that scan or test are for systems you own or have written permission to test.', tour: 'Tour of the page',
  },
  ar: {
    title: 'علي العنزي | أدوات في الأمن السيبراني من الكويت',
    desc: 'أدوات علي العنزي في الأمن السيبراني، وهو مهندس وقيادي في أمن المعلومات في الكويت، وفيها أطر دول الخليج العربي وسجلات الشهادات والثغرات والأنظمة الصناعية والمعمارية، ولكل أداة صفحتها وشيفرتها.',
    name: 'علي العنزي', skip: 'انتقل إلى الأدوات', other: 'English', otherHref: '../', home: './',
    nav: [['#tools', 'الأدوات'], ['#books', 'الكتابان'], ['#author', 'عن علي']],
    lead: 'مهندس وقيادي في أمن المعلومات في الكويت، يبني أدوات في الأمن السيبراني لدول الخليج العربي ويحدث بها كتابيه.',
    browse: 'تصفح الأدوات', wall: `${wall.length} أداة، لكل منها شعارها.`,
    booksH: 'كتابان من العمل نفسه',
    booksP: 'ما تقيسه الأدوات وتتابعه وتجمعه يدخل في كتابين، مرجع عربي في 19 فصلا وكتاب إنجليزي في 23 فصلا.',
    books: [['https://gulfcyber.3li.info/', 'المرجع الخليجي الشامل'], ['https://cyberingulf.3li.info/', 'الكتاب الإنجليزي']], more: [['https://gulfcyber.3li.info/#research', 'البحث وراء الكتابين'], ['https://gulfcyber.3li.info/tools/', 'الأدوات بحسب فصول الكتاب']],
    booksAlt: 'الكتابان واقفان جنبا إلى جنب، المرجع العربي في الأمام والكتاب الإنجليزي خلفه',
    toolsH: 'الأدوات', search: 'ابحث بالاسم أو الموضوع', none: 'لا توجد أداة بهذه الكلمة، فجرب كلمة أقصر.', fresh: 'جديد', about: 'عن الأداة', page: 'افتح', code: 'الشيفرة',
    recentH: 'آخر التحديثات', playH: 'أدلة الاستجابة', playP: 'خطوات الساعات الأولى من الحادثة مكتوبة بالإنجليزية لتتبع تحت الضغط.',
    researchH: 'أبحاث منشورة',
    research: [['https://www.researchgate.net/publication/384449388', 'رفع مستوى استعدادات الأمن السيبراني في الجهات الحكومية بدولة الكويت من خلال تطبيق ضوابط إطار مركز أمان الإنترنت (CIS)', 'ورقة بحثية على ResearchGate'], ['https://www.cisecurity.org/insights/white-papers/cis-controls-v8-1-2-worksheet-arabic', 'ورقة عمل ضوابط CIS بالعربية، الإصدار 8.1.2', 'مركز أمان الإنترنت، يونيو 2026']],
    role: 'مهندس وقيادي في أمن المعلومات في الكويت',
    facts: [['هندسة الأمن', 'يقود هندسة الأمن في إحدى كبرى المؤسسات المالية في الكويت.'], ['اللجان', 'يرأس لجانا لمخاطر الأمن السيبراني في القطاع المالي في الكويت والخليج العربي.'], ['مجلس الإدارة', 'عضو سابق في مجلس إدارة إحدى كبرى شركات تقنية المعلومات في الكويت.'], ['التعليم', 'درجتا ماجستير من جامعة الكويت في تقنية المعلومات وفي علم المكتبات والمعلومات.']],
    contact: 'للتواصل', note: 'تنويه', notice: 'الأدوات عمل مستقل لعلي العنزي ولا تمثل أي جهة، وأدوات الفحص والاختبار تستخدم فقط على أنظمة تملكها أو معك إذن مكتوب باختبارها.', tour: 'جولة في الصفحة',
  },
};

const nameOf = (t, L) => t.name[L] || t.name.en;
const wayTo = (t) => t.site || `https://github.com/SiteQ8/${t.repo}`;
const idOf = (t) => t.repo || t.id;                         // a page of his without a public repository has an id only
const ltr = (s, L) => (L === 'ar' && !/[\u0600-\u06ff]/.test(s) ? ' dir="ltr"' : '');

function mark(t, up, size) {
  return t.mark ? `<img src="${up}assets/marks/${idOf(t)}.svg" width="${size}" height="${size}" alt=""${size < 48 ? '' : ' loading="lazy"'}>` : `<span class="letter" aria-hidden="true">${e(nameOf(t, 'en')[0].toUpperCase())}</span>`;
}
function item(t, L, up) {
  const w = T[L]; const n = nameOf(t, L);
  const words = [idOf(t), t.name.en, t.name.ar, t.what.en, t.what.ar].filter(Boolean).join(' ').toLowerCase();
  const about = t.about ? `<a href="${e(t.site.replace(/\/?$/, '/'))}about/${L === t.lang ? '' : `${L}/`}">${w.about}</a>` : '';
  return `<li data-w="${e(words)}">${mark(t, up, 48)}<div><h4><a href="${e(wayTo(t))}"${ltr(n, L)}>${e(n)}</a></h4><p>${e(t.what[L] || t.what.en)}</p><p class="go">${about}${t.repo ? `<a href="https://github.com/SiteQ8/${t.repo}">${w.code}</a>` : ''}</p></div></li>`;
}
function page(L) {
  const w = T[L]; const up = L === 'ar' ? '../' : ''; const o = L === 'ar' ? 'en' : 'ar'; const here = SITE + (L === 'ar' ? 'ar/' : '');
  const groups = topics.map((g) => ({ ...g, list: tools.filter((t) => t.topic === g.id) })).filter((g) => g.list.length);
  const known = new Set(tools.map(idOf));
  const recent = repos.filter((r) => !r.fork && known.has(r.name)).sort((a, b) => b.pushed.localeCompare(a.pushed)).slice(0, 8);
  const byName = Object.fromEntries(tools.map((t) => [idOf(t), t]));
  return `<!DOCTYPE html>
<html lang="${L}" dir="${L === 'ar' ? 'rtl' : 'ltr'}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'none'">
<title>${e(w.title)}</title>
<meta name="description" content="${e(w.desc)}">
<meta name="author" content="${e(w.name)}">
<meta name="theme-color" media="(prefers-color-scheme: light)" content="#ffffff">
<meta name="theme-color" media="(prefers-color-scheme: dark)" content="#0c1726">
<link rel="canonical" href="${here}">
<link rel="alternate" hreflang="en" href="${SITE}">
<link rel="alternate" hreflang="ar" href="${SITE}ar/">
<meta property="og:type" content="profile">
<meta property="og:title" content="${e(w.title)}">
<meta property="og:description" content="${e(w.desc)}">
<meta property="og:url" content="${here}">
<meta property="og:image" content="${SITE}assets/share-${L}.jpg">
<meta name="twitter:card" content="summary_large_image">
<link rel="icon" type="image/svg+xml" href="${up}assets/icon.svg">
<link rel="apple-touch-icon" href="${up}assets/icon-192.png">
<link rel="manifest" href="${up}manifest.webmanifest">
<link rel="stylesheet" href="${up}assets/site.css">
<link rel="stylesheet" href="${up}about/guide.css">
<script src="${up}assets/site.js" defer></script>
</head>
<body>
<a class="skip" href="#tools">${w.skip}</a>
<header class="top">
  <div class="wrap">
    <a class="who" href="${w.home}"><img src="${up}assets/icon.svg" width="40" height="40" alt=""><span>${e(w.name)}</span></a>
    <nav aria-label="${L === 'ar' ? 'أقسام الصفحة' : 'Parts of the page'}">${w.nav.map(([h, t]) => `<a href="${h}">${t}</a>`).join('')}</nav>
    <div class="ends"><a href="${w.otherHref}" lang="${o}" hreflang="${o}">${w.other}</a><a class="line" href="https://github.com/SiteQ8">GitHub</a></div>
  </div>
</header>
<main>
  <section class="hero">
    <div class="wrap">
      <div class="say">
        <h1>${e(w.name)}</h1>
        <p class="lead">${e(w.lead)}</p>
        <p class="acts"><a class="btn" href="#tools">${w.browse}</a><a class="plain" href="https://3li.info" dir="ltr">3li.info</a></p>
      </div>
      <div class="wall" id="wall">
        <div class="marks">${wall.map((t) => `<a href="${e(wayTo(t))}" tabindex="-1" aria-hidden="true" data-n="${e(nameOf(t, L))}" data-p="${e(t.what[L] || t.what.en)}">${mark(t, up, 44)}</a>`).join('')}</div>
        <p class="wall-say" data-rest="${e(w.wall)}">${e(w.wall)}</p>
      </div>
    </div>
  </section>
  <section class="books" id="books">
    <div class="wrap">
      <img src="${up}assets/books-${L}.webp" width="800" height="674" alt="${e(w.booksAlt)}" loading="lazy">
      <div>
        <h2>${e(w.booksH)}</h2>
        <p>${e(w.booksP)}</p>
        <p class="acts">${w.books.map(([h, t], i) => `<a class="${i ? 'plain' : 'btn'}" href="${h}">${e(t)}</a>`).join('')}</p>
        <p class="acts more">${w.more.map(([h, t]) => `<a class="plain" href="${h}">${e(t)}</a>`).join('')}</p>
      </div>
    </div>
  </section>
  <section class="tools" id="tools">
    <div class="wrap">
      <div class="tools-h">
        <h2>${w.toolsH}</h2>
        <label class="find"><span class="hide">${w.search}</span><input type="search" id="find" placeholder="${w.search}" autocomplete="off"></label>
      </div>
      <nav class="topics" aria-label="${L === 'ar' ? 'المواضيع' : 'Subjects'}">${groups.map((g) => `<a href="#${g.id}">${e(g[L])} <span>${g.list.length}</span></a>`).join('')}</nav>
      <p class="none" id="none" role="status" hidden>${e(w.none)}</p>
      <div id="fresh" data-title="${w.fresh}" data-code="${w.code}"></div>
      ${groups.map((g) => `<section class="group" id="${g.id}"><h3>${e(g[L])}</h3><ul>${g.list.map((t) => item(t, L, up)).join('')}</ul></section>`).join('\n      ')}
    </div>
  </section>
  <section class="work" id="work">
    <div class="wrap">
      <div>
        <h2>${w.recentH}</h2>
        <ol id="recent">${recent.map((r) => `<li><a href="${e(wayTo(byName[r.name]))}"${ltr(nameOf(byName[r.name], L), L)}>${e(nameOf(byName[r.name], L))}</a><time datetime="${r.pushed.slice(0, 10)}">${day(r.pushed, L)}</time></li>`).join('')}</ol>
      </div>
      <div>
        <h2>${w.researchH}</h2>
        <ul class="papers">${w.research.map(([h, t, p]) => `<li><a href="${h}">${e(t)}</a><span>${e(p)}</span></li>`).join('')}</ul>
        <h2>${w.playH}</h2>
        <p class="soft">${e(w.playP)}</p>
        <ul class="plays">${PLAYBOOKS.map(([f, en, ar]) => `<li><a href="https://github.com/SiteQ8/SiteQ8/blob/main/playbooks/${f}.md">${L === 'ar' ? ar : en}</a></li>`).join('')}</ul>
      </div>
    </div>
  </section>
  <section class="author" id="author">
    <div class="wrap">
      <div class="author-h"><img src="${up}assets/author.webp" width="440" height="440" alt="${e(w.name)}" loading="lazy"><div><h2>${e(w.name)}</h2><p>${e(w.role)}</p><p><a href="https://3li.info" dir="ltr">3li.info</a></p></div></div>
      <dl>${w.facts.map(([h, p]) => `<div><dt>${e(h)}</dt><dd>${e(p)}</dd></div>`).join('')}</dl>
    </div>
  </section>
</main>
<footer>
  <div class="wrap">
    <div><h2>${w.note}</h2><p>${e(w.notice)}</p></div>
    <ul>
      <li><a href="mailto:site@hotmail.com" dir="ltr">site@hotmail.com</a></li>
      <li><a href="https://www.linkedin.com/in/alenizi/">LinkedIn</a></li>
      <li><a href="https://github.com/SiteQ8">GitHub</a></li>
      <li><button type="button" data-tour>${w.tour}</button></li>
    </ul>
  </div>
</footer>
${guide.replace(/\{up\}/g, up)}</body>
</html>
`;
}

// ---------- the README, which GitHub shows on the profile ----------
function readme() {
  const w = T.en; const cell = (t) => `<td width="33%" valign="top"><img src="docs/assets/marks/${idOf(t)}.svg" width="40" height="40" alt=""><br><a href="${e(wayTo(t))}"><b>${e(nameOf(t, 'en'))}</b></a>${t.name.ar && t.name.ar !== t.name.en ? ` ${e(t.name.ar)}` : ''}<br>${e(t.what.en)}</td>`;
  const table = (list) => { const rows = []; for (let i = 0; i < list.length; i += 3) rows.push(`<tr>${list.slice(i, i + 3).map(cell).join('')}</tr>`); return `<table>\n${rows.join('\n')}\n</table>`; };
  const first = tools.filter((t) => t.first !== null && t.first !== undefined && t.topic !== 'people').slice(0, 21);
  const groups = topics.map((g) => ({ ...g, list: tools.filter((t) => t.topic === g.id) })).filter((g) => g.list.length);
  return `<p align="center"><a href="${SITE}"><picture>
<source media="(prefers-color-scheme: dark)" srcset="docs/assets/banner-dark.svg">
<img src="docs/assets/banner.svg" width="100%" alt="Ali AlEnezi, علي العنزي: cybersecurity tools for the Arabian Gulf, and the two books they keep up to date">
</picture></a></p>

I am a senior security architect in Kuwait. I build security tools for the Arabian Gulf, and what they measure and record keeps my two textbooks up to date.

<div dir="rtl">

مهندس وقيادي في أمن المعلومات في الكويت، أبني أدوات في الأمن السيبراني لدول الخليج العربي، وما تقيسه وتجمعه يحدث به كتاباي.

</div>

[All the tools](${SITE}) | [الأدوات بالعربية](${SITE}ar/)&lrm; | [3li.info](https://3li.info) | [LinkedIn](https://www.linkedin.com/in/alenizi/) | [site@hotmail.com](mailto:site@hotmail.com)

## Where to start

${table(first)}

## The books

<a href="https://cyberingulf.3li.info/"><img src="docs/assets/books-en.webp" width="380" align="right" alt="${e(w.booksAlt)}"></a>

**[Cybersecurity in the Gulf](https://cyberingulf.3li.info/)** is an English textbook in 23 chapters on the threats, the laws and the practice of the six Arabian Gulf states.

The Arabic reference is **[المرجع الخليجي الشامل في الأمن السيبراني](https://gulfcyber.3li.info/)**&lrm;, in 19 chapters for universities, government bodies and practitioners.

Each site shows the research behind the book, and which tool feeds which chapter: [in English](https://cyberingulf.3li.info/tools/) and [بالعربية](https://gulfcyber.3li.info/tools/)&lrm;.

<br clear="both">

## Published research

${w.research.map(([h, t, p]) => `- [${t}](${h}). ${p}.`).join('\n')}

## All the tools by subject

${groups.map((g) => `<details>\n<summary><b>${e(g.en)}</b> (${g.list.length})</summary>\n\n${table(g.list)}\n\n</details>`).join('\n\n')}

## Playbooks

Guides for the first hours of an incident, with detection queries for Microsoft Sentinel and Splunk and the response phases of NIST SP 800-61.

${PLAYBOOKS.map(([f, en]) => `- [${en}](playbooks/${f}.md)`).join('\n')}

Corrections are welcome, see [CONTRIBUTING.md](CONTRIBUTING.md).

---

${w.notice}

The list and both pages of [github.3li.info](${SITE}) come from \`docs/assets/tools.json\`: edit it and run \`node scripts/build.mjs\`. New repositories show on the site by themselves within the hour.
`;
}

mkdirSync(join(root, 'docs/ar'), { recursive: true });
writeFileSync(join(root, 'readme.md'), readme());
writeFileSync(join(root, 'docs/index.html'), page('en'));
writeFileSync(join(root, 'docs/ar/index.html'), page('ar'));
const { at } = read('docs/assets/tools.json');
writeFileSync(join(root, 'docs/sitemap.xml'), `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:xhtml="http://www.w3.org/1999/xhtml">
${['', 'ar/'].map((u) => `  <url><loc>${SITE}${u}</loc><lastmod>${at}</lastmod><xhtml:link rel="alternate" hreflang="en" href="${SITE}"/><xhtml:link rel="alternate" hreflang="ar" href="${SITE}ar/"/></url>`).join('\n')}
</urlset>
`);
console.log(`${tools.length} tools, ${own} for security, both pages and the README printed`);
