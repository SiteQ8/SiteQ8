// Prints the two pages of the site, English at / and Arabic at /ar/, and the README that GitHub shows on the profile.
// The tools are in docs/assets/tools.json, the questions of the first screen and their films in docs/assets/questions.json. After a change: node scripts/build.mjs
import { readFileSync, writeFileSync, existsSync, mkdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { join, dirname } from 'node:path';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const read = (p) => JSON.parse(readFileSync(join(root, p), 'utf8'));
const { at, topics, tools } = read('docs/assets/tools.json');
const questions = read('docs/assets/questions.json');
const guide = existsSync(join(root, 'templates/guide.html')) ? readFileSync(join(root, 'templates/guide.html'), 'utf8') : '';
const e = (s) => String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
const SITE = 'https://github.3li.info/';

const T = {
  en: {
    title: 'Ali AlEnezi | Cybersecurity tools for the Arabian Gulf',
    desc: 'Cybersecurity tools by Ali AlEnezi, each shown at work: who to notify after a breach, which names imitate yours, what a framework still asks of you, what a quantum computer would break.',
    name: 'Ali AlEnezi', skip: 'Skip to the tools', other: 'العربية', otherHref: 'ar/', nav: [['#tools', 'Tools'], ['#books', 'My books'], ['#me', 'About me']],
    h1: 'Cybersecurity tools for the Arabian Gulf', lead: 'I built each one to answer a question. Pick yours and watch it work.',
    open: 'Open', how: 'How it works', code: 'Code', stop: 'Pause the film', play: 'Play the film',
    toolsH: 'All the tools', search: 'What are you looking for? Try phishing, certificate or CIS', find: 'Search the tools', none: 'Nothing here by that word. Try a shorter one.', fresh: 'New', more: 'Show the rest', topics: 'Subjects',
    booksH: 'My books', books: ['I wrote an Arabic reference for universities and government bodies, and an English textbook for university courses. Both are about cybersecurity in the Arabian Gulf.', 'What these tools gather every week, the notification deadlines, the laws and the look-alike domains, goes into the next editions of both.'],
    booksL: [['https://cyberingulf.3li.info/', 'The English textbook'], ['https://gulfcyber.3li.info/', 'The Arabic reference'], ['https://cyberingulf.3li.info/tools/', 'Which tool serves which chapter']], booksAlt: 'The two books standing side by side, the English textbook in front and the Arabic reference behind it',
    meH: 'About me', me: ['I am a senior security architect in Kuwait. I lead security architecture at one of the largest financial institutions in the country, and I chair cybersecurity risk committees in the financial sector in Kuwait and the Arabian Gulf.', 'I am a former board member of one of the largest information technology companies in Kuwait. My two master’s degrees are from Kuwait University, one in information technology and one in library and information science.'],
    papersH: 'Two papers I have published', papers: [['https://www.researchgate.net/publication/384449388', 'Raising the cybersecurity readiness of government bodies in Kuwait by applying the CIS Controls', 'In Arabic, on ResearchGate'], ['https://www.cisecurity.org/insights/white-papers/cis-controls-v8-1-2-worksheet-arabic', 'CIS Controls v8.1.2 Worksheet in Arabic', 'Published by the Center for Internet Security, June 2026']],
    write: 'Write to me', notice: 'These tools are my own independent work and represent no other body. Use the ones that scan or test on systems you own, or have written permission to test.', tour: 'Tour of the page',
  },
  ar: {
    title: 'علي العنزي | أدوات أمن سيبراني للخليج العربي',
    desc: 'أدوات علي العنزي في الأمن السيبراني وهي تعمل أمامك، من تبلغ بعد الاختراق، وأي النطاقات يقلد اسمك، وماذا بقي عليك من الضوابط، وما الذي يكسره الحاسوب الكمي.',
    name: 'علي العنزي', skip: 'انتقل إلى الأدوات', other: 'English', otherHref: '../', nav: [['#tools', 'الأدوات'], ['#books', 'كتبي'], ['#me', 'عني']],
    h1: 'أدوات أمن سيبراني للخليج العربي', lead: 'بنيت كل أداة لتجيب عن سؤال، فاختر سؤالك وشاهدها وهي تعمل.',
    open: 'افتحها', how: 'شرحها', code: 'الشيفرة', stop: 'أوقف العرض', play: 'شغل العرض',
    toolsH: 'كل الأدوات', search: 'عن ماذا تبحث؟ جرب تصيد أو شهادة أو CIS', find: 'ابحث في الأدوات', none: 'لا توجد أداة بهذه الكلمة، فجرب كلمة أقصر.', fresh: 'جديد', more: 'اعرض البقية', topics: 'المواضيع',
    booksH: 'كتبي', books: ['كتبت مرجعا عربيا للجامعات والجهات الحكومية، وكتابا إنجليزيا للمقررات الجامعية، وكلاهما عن الأمن السيبراني في الخليج العربي.', 'وما تجمعه هذه الأدوات كل أسبوع من مهل وقوانين ونطاقات منتحلة يدخل في طبعاتهما القادمة.'],
    booksL: [['https://gulfcyber.3li.info/', 'المرجع العربي'], ['https://cyberingulf.3li.info/', 'الكتاب الإنجليزي'], ['https://gulfcyber.3li.info/tools/', 'أي أداة تخدم أي فصل']], booksAlt: 'الكتابان واقفان جنبا إلى جنب، المرجع العربي في الأمام والكتاب الإنجليزي خلفه',
    meH: 'عني', me: ['أنا مهندس وقيادي في أمن المعلومات في الكويت، أقود هندسة الأمن في إحدى كبرى المؤسسات المالية فيها، وأرأس لجانا لمخاطر الأمن السيبراني في القطاع المالي في الكويت والخليج العربي.', 'كنت عضوا في مجلس إدارة إحدى كبرى شركات تقنية المعلومات في الكويت، ومعي درجتا ماجستير من جامعة الكويت، واحدة في تقنية المعلومات والأخرى في علم المكتبات والمعلومات.'],
    papersH: 'نشرت ورقتين', papers: [['https://www.researchgate.net/publication/384449388', 'رفع مستوى استعدادات الأمن السيبراني في الجهات الحكومية بدولة الكويت من خلال تطبيق ضوابط إطار مركز أمان الإنترنت (CIS)', 'ورقة بحثية على ResearchGate'], ['https://www.cisecurity.org/insights/white-papers/cis-controls-v8-1-2-worksheet-arabic', 'ورقة عمل ضوابط CIS بالعربية، الإصدار 8.1.2', 'نشرها مركز أمان الإنترنت في يونيو 2026']],
    write: 'راسلني', notice: 'هذه الأدوات عملي المستقل ولا تمثل أي جهة، فاستخدم أدوات الفحص والاختبار على أنظمة تملكها أو معك إذن مكتوب باختبارها.', tour: 'جولة في الصفحة',
  },
};

const idOf = (t) => t.repo || t.id;                          // a page of his without a public repository has an id only
const nameOf = (t, L) => t.name[L] || t.name.en;
const code = (t) => (t.repo ? `https://github.com/SiteQ8/${t.repo}` : null);
const how = (t, L) => t.how && t.how[L];
const wayTo = (t, L) => (t.open && t.open[L]) || t.site || how(t, L) || code(t);   // the tool in the language of the visitor, where it has both
const ltr = (s, L) => (L === 'ar' && !/[\u0600-\u06ff]/.test(s) ? ' dir="ltr"' : '');
const byId = Object.fromEntries(tools.map((t) => [idOf(t), t]));
const subject = Object.fromEntries(topics.map((g) => [g.id, `${g.ar} ${g.en}`]));

function links(t, L) {
  const w = T[L]; const to = wayTo(t, L); const out = [];
  if (how(t, L) && how(t, L) !== to) out.push(`<a href="${e(how(t, L))}">${w.how}</a>`);
  if (code(t) && code(t) !== to) out.push(`<a href="${code(t)}">${w.code}</a>`);
  return out.length ? `<p class="go">${out.join('')}</p>` : '';
}
function item(t, L, up) {
  const n = nameOf(t, L); const words = [...new Set([idOf(t), t.name.en, t.name.ar, t.what.en, t.what.ar, t.more, subject[t.topic]].filter(Boolean).join(' ').toLowerCase().replace(/[.,;:()«»“”"،؟?]/g, ' ').split(/\s+/))].join(' ');   // what a search looks in, each word once
  const mark = t.mark ? `<img src="${up}assets/marks/${idOf(t)}.svg" width="40" height="40" alt="" loading="lazy">` : `<span class="letter" aria-hidden="true">${e(n[0])}</span>`;
  return `<li data-w="${e(words)}">${mark}<div><h4><a href="${e(wayTo(t, L))}"${ltr(n, L)}>${e(n)}</a></h4><p>${e(t.what[L] || t.what.en)}</p>${links(t, L)}</div></li>`;
}
// one question: what it asks, the tool that answers, and the film
function ask(q, i, L) {
  const t = byId[q.tool]; const w = T[L]; const n = nameOf(t, L);
  return `<li><button type="button" data-f="${q.file[L]}" data-w="${q.size[0]}" data-h="${q.size[1]}"${i ? '' : ' aria-current="true"'}>${e(q[L])}</button><template><b${ltr(n, L)}>${e(n)}</b><span>${e(t.what[L])}</span><span class="go"><a href="${e(wayTo(t, L))}">${w.open}</a>${how(t, L) && how(t, L) !== wayTo(t, L) ? `<a href="${e(how(t, L))}">${w.how}</a>` : ''}</span></template></li>`;
}

function page(L) {
  const w = T[L]; const up = L === 'ar' ? '../' : ''; const o = L === 'ar' ? 'en' : 'ar'; const here = SITE + (L === 'ar' ? 'ar/' : '');
  const groups = topics.map((g) => ({ ...g, list: tools.filter((t) => t.topic === g.id && !t.book) })).filter((g) => g.list.length);
  const q0 = questions[0]; const first = ask(q0, 0, L).match(/<template>([\s\S]*)<\/template>/)[1];
  return `<!DOCTYPE html>
<html lang="${L}" dir="${L === 'ar' ? 'rtl' : 'ltr'}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; media-src 'self'; font-src 'self'; connect-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'none'">
<title>${e(w.title)}</title>
<meta name="description" content="${e(w.desc)}">
<meta name="author" content="${e(w.name)}">
<meta name="theme-color" content="#0b2239">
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
<div class="stage">
  <header class="wrap top">
    <a class="who" href="./"><img src="${up}assets/icon.svg" width="38" height="38" alt=""><span>${e(w.name)}</span></a>
    <nav aria-label="${L === 'ar' ? 'أقسام الصفحة' : 'Parts of the page'}">${w.nav.map(([h, t]) => `<a href="${h}">${t}</a>`).join('')}</nav>
    <div class="ends"><a href="${w.otherHref}" lang="${o}" hreflang="${o}">${w.other}</a><a href="https://github.com/SiteQ8">GitHub</a></div>
  </header>
  <main class="wrap">
    <h1>${e(w.h1)}</h1>
    <p class="lead">${e(w.lead)}</p>
    <div class="show" id="ask">
      <div class="screen">
        <video poster="${up}films/${q0.file[L]}.jpg" data-up="${up}films/" muted playsinline preload="none" aria-describedby="now"></video>
        <button type="button" class="hold" data-stop="${w.stop}" data-play="${w.play}" aria-label="${w.stop}"></button>
      </div>
      <p class="now" id="now" aria-live="polite">${first}</p>
      <ol class="qs">
        ${questions.map((q, i) => ask(q, i, L)).join('\n        ')}
      </ol>
    </div>
  </main>
</div>
<section class="tools wrap" id="tools">
  <div class="tools-h">
    <h2>${w.toolsH}</h2>
    <label class="find"><span class="hide">${w.find}</span><input type="search" id="find" placeholder="${w.search}" autocomplete="off"></label>
  </div>
  <nav class="topics" aria-label="${w.topics}">${groups.map((g) => `<a href="#${g.id}">${e(g[L])}</a>`).join('')}</nav>
  <p class="none" id="none" role="status" hidden>${e(w.none)}</p>
  <div id="fresh" data-title="${w.fresh}" data-code="${w.code}" data-more="${w.more}"></div>
  ${groups.map((g) => `<section class="group" id="${g.id}"><h3>${e(g[L])}</h3><ul>${g.list.map((t) => item(t, L, up)).join('')}</ul></section>`).join('\n  ')}
</section>
<section class="books" id="books">
  <div class="wrap">
    <img src="${up}assets/books-${L}.webp" width="800" height="674" alt="${e(w.booksAlt)}" loading="lazy">
    <div>
      <h2>${e(w.booksH)}</h2>
      ${w.books.map((p) => `<p>${e(p)}</p>`).join('')}
      <p class="ways">${w.booksL.map(([h, t]) => `<a href="${h}">${e(t)}</a>`).join('')}</p>
    </div>
  </div>
</section>
<section class="me wrap" id="me">
  <img src="${up}assets/author.webp" width="440" height="440" alt="${e(w.name)}" loading="lazy">
  <div>
    <h2>${e(w.meH)}</h2>
    ${w.me.map((p) => `<p>${e(p)}</p>`).join('')}
    <h3>${e(w.papersH)}</h3>
    <ul>${w.papers.map(([h, t, p]) => `<li><a href="${h}">${e(t)}</a><span>${e(p)}</span></li>`).join('')}</ul>
    <h3>${e(w.write)}</h3>
    <p class="ways"><a href="mailto:site@hotmail.com" dir="ltr">site@hotmail.com</a><a href="https://www.linkedin.com/in/alenizi/">LinkedIn</a><a href="https://3li.info" dir="ltr">3li.info</a></p>
  </div>
</section>
<footer>
  <div class="wrap"><p>${e(w.notice)}</p><button type="button" data-tour>${w.tour}</button></div>
</footer>
${guide.replace(/\{up\}/g, up)}</body>
</html>
`;
}

// ---------- the README, which GitHub shows on the profile ----------
function readme() {
  const w = T.en; const rows = questions.map((q) => { const t = byId[q.tool]; return `| ${q.en} | [${nameOf(t, 'en')}](${wayTo(t, 'en')}) |`; });
  const list = (g) => g.map((t) => `- **[${nameOf(t, 'en')}](${wayTo(t, 'en')})**: ${t.what.en}${how(t, 'en') && how(t, 'en') !== wayTo(t, 'en') ? ` [How it works](${how(t, 'en')}).` : ''}`).join('\n');
  const groups = topics.map((g) => ({ ...g, list: tools.filter((t) => t.topic === g.id && !t.book) })).filter((g) => g.list.length);
  return `# Ali AlEnezi | علي العنزي

[![Five of the tools at work: a fake traffic fine is caught, the bodies to notify after a breach are listed, new names are scored, an attack on a desalination plant is stopped and a quantum deadline is moved](docs/films/profile.gif)](${SITE})

I build cybersecurity tools for the Arabian Gulf. Each one answers a question, and **[github.3li.info](${SITE})** shows them at work.

| The question | The tool that answers it |
| --- | --- |
${rows.join('\n')}

<div dir="rtl">

أبني أدوات أمن سيبراني للخليج العربي، وكل أداة تجيب عن سؤال، وتجدها كلها بالعربية في **[github.3li.info/ar](${SITE}ar/)**&rlm;.

</div>

## All the tools

${groups.map((g) => `<details>\n<summary><b>${e(g.en)}</b></summary>\n\n${list(g.list)}\n\n</details>`).join('\n\n')}

## My books

<a href="https://cyberingulf.3li.info/"><img src="docs/assets/books-en.webp" width="320" align="right" alt="${e(w.booksAlt)}"></a>

**[Cybersecurity in the Gulf](https://cyberingulf.3li.info/)** is my English textbook for university courses.

**[المرجع الخليجي الشامل في الأمن السيبراني](https://gulfcyber.3li.info/)**&lrm; is my Arabic reference for universities and government bodies.

${w.books[1]} [Which tool serves which chapter](https://cyberingulf.3li.info/tools/).

<br clear="both">

## About me

${w.me.join(' ')}

${w.papersH}:

${w.papers.map(([h, t, p]) => `- [${t}](${h}). ${p}.`).join('\n')}

[site@hotmail.com](mailto:site@hotmail.com) | [LinkedIn](https://www.linkedin.com/in/alenizi/) | [3li.info](https://3li.info)

---

${w.notice}

To correct a tool or its description, see [CONTRIBUTING.md](CONTRIBUTING.md). The pages come from \`docs/assets/tools.json\` and \`docs/assets/questions.json\`: edit them and run \`node scripts/build.mjs\`.
`;
}

mkdirSync(join(root, 'docs/ar'), { recursive: true });
writeFileSync(join(root, 'readme.md'), readme());
writeFileSync(join(root, 'docs/index.html'), page('en'));
writeFileSync(join(root, 'docs/ar/index.html'), page('ar'));
// the pages of tools that have no site of their own live here too
const hosted = tools.filter((t) => t.how && t.how.en.startsWith(SITE));
const entry = (en, ar) => [en, ar].map((u) => `  <url><loc>${u}</loc><lastmod>${at}</lastmod><xhtml:link rel="alternate" hreflang="en" href="${en}"/><xhtml:link rel="alternate" hreflang="ar" href="${ar}"/></url>`).join('\n');
writeFileSync(join(root, 'docs/sitemap.xml'), `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:xhtml="http://www.w3.org/1999/xhtml">
${[entry(SITE, `${SITE}ar/`), ...hosted.map((t) => entry(t.how.en, t.how.ar))].join('\n')}
</urlset>
`);
console.log(`${tools.length} tools, ${questions.length} questions, both pages and the README printed`);
