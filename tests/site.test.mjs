import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, existsSync, statSync } from 'node:fs';

const at = (p) => new URL('../' + p, import.meta.url);
const text = (p) => readFileSync(at(p), 'utf8');
const { tools, topics } = JSON.parse(text('docs/assets/tools.json'));
const questions = JSON.parse(text('docs/assets/questions.json'));
const pages = { en: text('docs/index.html'), ar: text('docs/ar/index.html') };

test('every question has its tool and its films, for a desk and for a phone', () => {
  for (const q of questions) {
    assert.ok(tools.some((t) => (t.repo || t.id) === q.tool), q.tool);
    for (const L of ['ar', 'en']) for (const end of ['.mp4', '.jpg', '-phone.mp4', '-phone.jpg']) {
      const f = 'docs/films/' + q.file[L] + end;
      assert.ok(existsSync(at(f)), f);
      assert.ok(statSync(at(f)).size < 2.5e6, f + ' is too heavy for a first screen');
    }
  }
});

test('every tool says in one sentence what the visitor gets, in both languages', () => {
  const known = new Set(topics.map((g) => g.id));
  for (const t of tools) {
    const n = t.repo || t.id;
    assert.ok(known.has(t.topic), n + ' has no subject');
    for (const L of ['ar', 'en']) {
      assert.ok(t.what[L] && t.what[L].length < 170, `${n} ${L}: ${t.what[L]}`);
      assert.match(t.what[L], /[.؟?]$/, n + ' ' + L);
    }
  }
});

test('the film stands right under the title on both pages', () => {
  for (const [L, s] of Object.entries(pages)) {
    const h1 = s.indexOf('</h1>'), film = s.indexOf('<video');
    assert.ok(h1 > 0 && film > h1, L);
    const between = s.slice(h1, film).replace(/<[^>]+>/g, ' ').trim().split(/\s+/);
    assert.ok(between.length < 25, `${L}: ${between.length} words come before the film`);
  }
});

test('the pages say nothing twice and link to nothing on this machine', () => {
  for (const s of Object.values(pages)) {
    assert.ok(!/localhost|127\.0\.0\.1|undefined|\bNaN\b/.test(s));
    const ids = [...s.matchAll(/ id="([^"]+)"/g)].map((m) => m[1]);
    assert.equal(ids.length, new Set(ids).size, 'an id is used twice');
  }
});
