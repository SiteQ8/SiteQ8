// Writes the About box of every repository: the sentence at the top of its README, the page to open, and its topics.
//   node scripts/about.mjs --dry            shows what would change
//   GH_TOKEN=... node scripts/about.mjs     writes it; the token needs the repo scope
//   node scripts/about.mjs Sadu Raed        only these
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const OWNER = 'SiteQ8';
const dry = process.argv.includes('--dry');
const only = process.argv.slice(2).filter((x) => !x.startsWith('--'));
const token = process.env.GH_TOKEN || '';
const { tools } = JSON.parse(readFileSync(fileURLToPath(new URL('../docs/assets/tools.json', import.meta.url)), 'utf8'));

// The front of the account itself is not a tool, so it is written here.
const PROFILE = { repo: OWNER, about: 'Ali AlEnezi, senior security architect in Kuwait. Cybersecurity tools for the Arabian Gulf, in Arabic and English, each with a page that shows it at work.', site: 'https://github.3li.info/' };

// Topics to add where a repository had few or none.
const ADD = {
  SiteQ8: 'cybersecurity security-tools gcc arabic portfolio',
  gbaseline: 'email-security spf dmarc dnssec https hsts tls post-quantum gcc arabic open-data',
  KWTCyberWatch: 'certificate-transparency typosquatting brand-protection phishing-detection threat-intelligence kuwait',
  Miyar: 'security-architecture checklist third-party-risk vendor-risk corf banking kuwait arabic compliance',
  Qassas: 'digital-forensics dfir incident-response training arabic kuwait',
  'alenezi-tool': 'bash security-tools',
  'arabic-cis-controls-repo': 'cis-controls arabic glossary cybersecurity compliance',
  'ciso-executive-dashboard': 'ciso security-metrics kpi governance cybersecurity',
  'CloudMCP-Arsenal': 'mcp mcp-server cloud-security ai-security python',
  'cvedb-api-dashboard': 'cve cvedb shodan vulnerabilities dashboard kuwait',
  CyberArsenal: 'security-tools cybersecurity awesome-list',
  'cybersec-toolkit': 'security-tools cybersecurity beginners learning',
  'cyberstrategy-workbench': 'ciso security-strategy governance',
  'digital-inventory': 'digital-legacy family privacy offline-first arabic kuwait',
  'domain-squatting': 'typosquatting domain-squatting phishing-detection brand-protection cybersecurity',
  FalconOT: 'ot-security ics ics-security iot-security asset-inventory purdue-model',
  GulfCyber: 'cybersecurity arabic book gcc cybersecurity-education labs kuwait',
  'help-eworldq8': 'help troubleshooting guides arabic bilingual',
  'ics-iot-ot-framework': 'ics ot iot ics-security ot-security hardening scada checklist',
  KaliMCP: 'mcp mcp-server kali-linux penetration-testing security-tools docker',
  'kuwait-financial-frameworks': 'kuwait cbk regulation compliance banking fintech pci-dss',
  KWT5h13ld: 'security-audit linux cloud-security',
  KWTWatch: 'ransomware threat-intelligence osint gcc kuwait',
  'LLM-DFIR': 'dfir llm ai-security forensics incident-response mcp',
  'M365-Defender-Hunting': 'kql microsoft-defender microsoft-sentinel threat-hunting',
  'M365-Defender-Kuwait-Hunting': 'kql microsoft-defender microsoft-sentinel threat-hunting fraud-detection kuwait',
  'MCP-CTF-Demo': 'mcp mcp-server ctf ai-security ai-agents python',
  NetMap: 'asset-management inventory network it-asset-management',
  osint: 'osint phishing investigation training certificate-transparency',
  'OSINT-Tools': 'osint osint-resources awesome-list',
  passwordcracking: 'password-security lab',
  PhishBOT: 'phishing phishing-detection telegram-bot rest-api',
  PhishHunter: 'phishing phishing-detection url-scanner python',
  phishing: 'phishing-detection certificate-transparency newly-registered-domains brand-protection',
  PhishWatch: 'phishing-detection certificate-transparency brand-protection',
  python_network: 'python networking telnet dns education',
  pythonpentools: 'python reconnaissance security-tools education',
  'scam-game': 'scam-detection security-awareness phishing game arabic kuwait',
  SecAudit: 'security-audit web-security security-headers reporting python',
  'secure-api-service': 'api-security secure-coding authentication rate-limiting education',
  'secure-architecture-blueprints': 'security-architecture reference-architecture banking ot-security cloud-security payments',
  SecureArch: 'security-architecture threat-modeling stride',
  'secureops-compass': 'security-assessment security-posture governance python',
  'security-architecture-motion-lab': 'security-architecture zero-trust animation education',
  'sentinel-studio': 'security-assessment findings reporting client-side',
  'SiteQ8-CyberToolkit': 'bash security-tools log-analysis linux',
  'soc-tools': 'soc security-operations blue-team awesome-list open-source',
  sp: 'kuwait nonprofit volunteering bilingual',
  ThreatMapper: 'nmap network-security risk-assessment vulnerability-management python',
  'vulnscan-framework': 'vulnerability-scanner web-security python',
  Kashif: 'ai secret-scanning',
  'CIS-Audit-Tool': 'cis-controls',
  'cis-controls-tool': 'cis-controls',
  'CIS-Benchmark-Compliance-Checker': 'cis-benchmark ubuntu linux',
  'CSCC-2-2026': 'saudi-arabia nca cscc compliance cybersecurity arabic mcp-server',
  'Saudi-Private-Sector-Controls': 'saudi-arabia nca compliance cybersecurity arabic mcp-server',
  'Saudi-Cloud-Controls': 'saudi-arabia nca cloud-security compliance arabic mcp-server',
  'Saudi-Data-Controls': 'saudi-arabia nca data-security compliance arabic mcp-server',
  'Kuwait-Data-Privacy-Regulation': 'kuwait citra data-privacy compliance arabic mcp-server',
  'Kuwait-Counter-Fraud-Framework': 'kuwait cbk fraud-prevention banking compliance arabic mcp-server',
  'Bahrain-Baseline-Controls': 'bahrain ncsc compliance cybersecurity arabic mcp-server',
  'Saudi-Personal-Data-Protection-Law': 'saudi-arabia pdpl sdaia data-privacy compliance arabic mcp-server',
};
// Topics that were misspelt, or that belong to another field.
const DROP = { PhishBOT: 'phising', PhishWatch: 'phising-awareness phisingdetect', 'CIS-Audit-Tool': 'ics', 'cis-controls-tool': 'ics ics-security', 'CIS-Benchmark-Compliance-Checker': 'ics' };
const words = (map, repo) => (map[repo] || '').split(' ').filter(Boolean);

async function api(method, path, body) {
  const r = await fetch(`https://api.github.com/repos/${OWNER}/${path}`, {
    method,
    headers: { accept: 'application/vnd.github+json', 'content-type': 'application/json', ...(token ? { authorization: `Bearer ${token}` } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  if (!r.ok) throw new Error(`${method} ${path}: ${r.status} ${(await r.text()).slice(0, 200)}`);
  return r.json();
}

let changed = 0;
const all = [PROFILE, ...tools.filter((x) => x.repo)].filter((x) => !only.length || only.includes(x.repo));
for (const t of all) {
  try {
    const now = await api('GET', t.repo);
    const had = now.topics || [];
    const want = { description: (t.about || now.description || '').slice(0, 350), homepage: t.site || (t.how && t.how.en) || now.homepage || '' };
    const topics = [...new Set([...had, ...words(ADD, t.repo)])].filter((x) => !words(DROP, t.repo).includes(x)).slice(0, 20);
    const box = now.description !== want.description || (now.homepage || '') !== want.homepage;
    const tags = topics.join() !== had.join();
    if (!box && !tags) continue;
    changed += 1;
    console.log(`${t.repo}${box ? `\n  ${want.description}\n  ${want.homepage}` : ''}${tags ? `\n  topics: ${topics.join(', ')}` : ''}`);
    if (dry) continue;
    if (box) await api('PATCH', t.repo, want);
    if (tags) await api('PUT', `${t.repo}/topics`, { names: topics });
  } catch (e) {
    console.log(`${t.repo}: ${e.message}`);
    process.exitCode = 1;
  }
}
console.log(`${changed} of ${all.length} ${dry ? 'would change' : 'changed'}`);
