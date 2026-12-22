// Writes the About box of every repository (description, website, topics) from docs/assets/tools.json, so the profile,
// the site and GitHub say the same thing.
//   node scripts/about.mjs --dry     shows what would change
//   GH_TOKEN=... node scripts/about.mjs     writes it; the token needs the repo scope
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const OWNER = 'SiteQ8';
const dry = process.argv.includes('--dry');
const token = process.env.GH_TOKEN || '';
const { tools } = JSON.parse(readFileSync(fileURLToPath(new URL('../docs/assets/tools.json', import.meta.url)), 'utf8'));
const TOPICS = {
  law: ['compliance', 'cybersecurity'], phish: ['phishing-detection', 'cybersecurity'], intel: ['vulnerabilities', 'cybersecurity'], soc: ['threat-hunting', 'incident-response'],
  ot: ['ics-security', 'ot-security'], arch: ['security-architecture', 'cybersecurity'], net: ['network-security', 'hardening'], app: ['application-security', 'cloud-security'],
  crypto: ['cryptography', 'tls'], ai: ['ai-security', 'mcp'], test: ['security-tools', 'cybersecurity'], learn: ['cybersecurity-education', 'security-awareness'], people: ['arabic', 'kuwait'],
};

async function api(method, path, body) {
  const r = await fetch(`https://api.github.com/repos/${OWNER}/${path}`, {
    method,
    headers: { accept: 'application/vnd.github+json', 'content-type': 'application/json', ...(token ? { authorization: `Bearer ${token}` } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  if (!r.ok) throw new Error(`${method} ${path}: ${r.status} ${(await r.text()).slice(0, 160)}`);
  return r.json();
}

let changed = 0;
for (const t of tools.filter((x) => x.repo)) {
  const want = { description: t.what.en.replace(/\.$/, '').slice(0, 350), homepage: t.site || '' };
  try {
    const now = await api('GET', t.repo);
    const topics = [...new Set([...(now.topics || []), ...(TOPICS[t.topic] || [])])].slice(0, 20);
    const box = now.description !== want.description || (now.homepage || '') !== want.homepage;
    const more = topics.length !== (now.topics || []).length;
    if (!box && !more) continue;
    changed += 1;
    console.log(`${t.repo}${box ? `\n  ${want.description}\n  ${want.homepage}` : ''}${more ? `\n  topics: ${topics.join(', ')}` : ''}`);
    if (dry) continue;
    if (box) await api('PATCH', t.repo, want);
    if (more) await api('PUT', `${t.repo}/topics`, { names: topics });
  } catch (e) {
    console.log(`${t.repo}: ${e.message}`);
    process.exitCode = 1;
  }
}
console.log(`${changed} of ${tools.length} ${dry ? 'would change' : 'changed'}`);
