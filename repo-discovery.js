'use strict';
/**
 * GitGuardian Standard discovery (owner order, 2026-12-16 16:44 CST):
 * agent framework files and skills are DISCOVERED inside a scanned
 * repository, the way keys, IDE configs and Hugging Face references
 * already are. Before this module, a repo scan never looked for agent
 * definitions or SKILL.md files at all: the Agents and Skills screens
 * were paste or name-a-path one-offs, so a LangChain agent or a
 * poisoned skill committed to a watched repository produced nothing,
 * exactly the failure the owner named with GitGuardian's new-repo
 * alert. This module is the shared discovery step for both repo scan
 * routes (github-scan.js scanBlobList and repo-scan.js local walk).
 */
const crypto = require('crypto');
const { scanAgentFiles } = require('./agent-scan');
// NOTE: skills.js requires github-scan.js, which requires this module;
// requiring skills at the top would close a circular dependency and
// arrive half-initialised. The path test is duplicated here (same
// regex as skills.isSkillPath) and analyseSkill is loaded lazily.
function isSkillPath(p) { return /(^|\/)SKILL\.md$/i.test(String(p || '')) || /(^|\/)skill\.md$/i.test(String(p || '')); }

function sha256(s) { return crypto.createHash('sha256').update(String(s)).digest('hex'); }
function gradeFor(score) { if (score >= 90) return 'A'; if (score >= 75) return 'B'; if (score >= 60) return 'C'; if (score >= 40) return 'D'; return 'F'; }

/* Package 42 (GitGuardian Standard conversion queue item 4): endpoint
 * and domain references discovered inside connected repos. Before this,
 * nothing extracted the URLs a repo actually points at: an MCP server
 * URL, an LLM base URL or a plain domain named in a config or code file
 * was invisible unless the user separately watched that endpoint or
 * domain by hand, and the LLM screen claimed repo-named endpoints were
 * discovered on scan when no such code existed. Extraction is
 * conservative: placeholder and documentation hosts are excluded, and
 * credentials embedded in a URL are never carried in the output (the
 * URL is redacted to scheme + host + path). */
const REF_URL_RE = /https?:\/\/[^\s"'`<>\\)\]}]+/gi;
const REF_EXCLUDED_HOSTS = new Set(['example.com', 'example.org', 'example.net', 'localhost', '127.0.0.1', 'www.w3.org', 'w3.org', 'json-schema.org', 'schemas.openxmlformats.org', 'opensource.org', 'www.apache.org', 'apache.org', 'creativecommons.org', 'github.com', 'raw.githubusercontent.com', 'api.github.com', 'npmjs.com', 'www.npmjs.com', 'registry.npmjs.org', 'pypi.org', 'files.pythonhosted.org', 'developer.mozilla.org', 'en.wikipedia.org', 'stackoverflow.com']);
const LLM_HOSTS = [/^api\.openai\.com$/, /\.openai\.azure\.com$/, /^api\.anthropic\.com$/, /^generativelanguage\.googleapis\.com$/, /^api\.cohere\.(com|ai)$/, /^api\.mistral\.ai$/, /^api\.groq\.com$/, /^api\.together\.xyz$/, /^api\.deepseek\.com$/];
const VECTOR_HOSTS = [/pinecone\.io$/, /weaviate\.io$/, /qdrant\.io$/, /trychroma\.com$/, /milvus\.io$/, /supabase\.co$/];
function classifyRef(u) {
  const host = u.hostname.toLowerCase(); const path = u.pathname.toLowerCase();
  if (/\/mcp(\/|$)/.test(path) || /^mcp\./.test(host)) return 'mcp-endpoint';
  if (LLM_HOSTS.some((re) => re.test(host)) || /\/(v1|v2)\/(chat|completions|embeddings|models)/.test(path) || /\/openai(\/|$)/.test(path)) return 'llm-endpoint';
  if (VECTOR_HOSTS.some((re) => re.test(host))) return 'vector-endpoint';
  return 'domain';
}
function discoverRefs(files) {
  const byKey = new Map(); const findings = [];
  for (const f of (Array.isArray(files) ? files : [])) {
    const text = String((f && f.content) || ''); if (!text) continue;
    const lines = text.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      for (const m of lines[i].matchAll(REF_URL_RE)) {
        let raw = m[0].replace(/[.,;]+$/, '');
        let u; try { u = new URL(raw); } catch { continue; }
        const host = u.hostname.toLowerCase();
        if (!host || REF_EXCLUDED_HOSTS.has(host) || !host.includes('.')) continue;
        const kind = classifyRef(u);
        const hasCreds = !!(u.username || u.password);
        const redacted = u.protocol + '//' + host + (u.port && !['80', '443'].includes(u.port) ? ':' + u.port : '') + (u.pathname === '/' ? '' : u.pathname);
        const key = kind + '|' + redacted;
        if (!byKey.has(key)) byKey.set(key, { url: redacted, host, kind, file: String(f.name), line: i + 1, insecure: u.protocol === 'http:', credentialInUrl: hasCreds });
        if (hasCreds) findings.push({ rule: 'REF_CREDENTIAL_IN_URL', severity: 'critical', file: String(f.name), line: i + 1, title: 'Credentials embedded in a ' + kind + ' URL', evidence: redacted, fix: 'Move the credentials out of the URL into a secret store or environment variable, and rotate them: a URL in a repo is copied into logs and history.' });
        else if (u.protocol === 'http:' && kind !== 'domain') findings.push({ rule: 'REF_INSECURE_ENDPOINT', severity: 'high', file: String(f.name), line: i + 1, title: kind + ' reached over plain http', evidence: redacted, fix: 'Use the https URL for this endpoint; plain http sends prompts, tool calls and any keys in the clear.' });
        else if (u.protocol === 'http:') findings.push({ rule: 'REF_INSECURE_DOMAIN', severity: 'low', file: String(f.name), line: i + 1, title: 'Domain reference over plain http', evidence: redacted, fix: 'Use the https form of this reference where the service offers it.' });
      }
    }
  }
  const refs = [...byKey.values()].sort((a, b) => (a.kind + a.url).localeCompare(b.kind + b.url));
  // One finding per rule+file+url, not per occurrence line.
  const seenF = new Set(); const uniqFindings = findings.filter((x) => { const k = x.rule + '|' + x.file + '|' + x.evidence; if (seenF.has(k)) return false; seenF.add(k); return true; });
  const counts = { critical: 0, high: 0, medium: 0, low: 0 }; for (const x of uniqFindings) if (counts[x.severity] != null) counts[x.severity]++;
  const score = Math.max(0, 100 - 40 * counts.critical - 25 * counts.high - 5 * counts.low);
  const hosts = [...new Set(refs.map((r) => r.host))].sort();
  const endpoints = refs.filter((r) => r.kind !== 'domain');
  return {
    ok: true, surface: 'endpoint-domain-refs-in-repo', assessed: refs.length > 0,
    refs, hosts, endpoints, refCount: refs.length, endpointCount: endpoints.length, hostCount: hosts.length,
    findings: uniqFindings, total: uniqFindings.length, counts, critical: counts.critical,
    grade: refs.length ? gradeFor(score) : null, score: refs.length ? score : null,
    fingerprint: refs.length ? sha256(refs.map((r) => r.kind + ':' + r.url).join('|') + '||' + uniqFindings.map((x) => x.rule + '|' + x.evidence).sort().join(',')) : null,
  };
}

const AGENT_FILE_RE = /\.(py|ya?ml|json|toml)$/i;
const MAX_AGENT_FILES = 50;
const MAX_SKILL_FILES = 20;

function isAgentCandidate(name) { return AGENT_FILE_RE.test(String(name || '')); }

/**
 * files: [{name, content}]. Returns { agentScan, skillScan } in the
 * same summary shape family as keysScan / ideScan / hfScan:
 * assessed flag, fingerprint over the discovered set, worst grade.
 * skillScan.analyses carries the per-skill analyseSkill results so
 * callers (monitor, onboarding) can ingest each skill's signals into
 * the Issues Inbox naming its path; summaries elsewhere use the
 * aggregate fields only.
 */
function discoverInRepo(files) {
  const list = Array.isArray(files) ? files : [];
  const agentFiles = list.filter((f) => f && isAgentCandidate(f.name)).slice(0, MAX_AGENT_FILES);
  const a = scanAgentFiles(agentFiles);
  const agentScan = { ...a, assessed: a.filesAssessed > 0 };

  const { analyseSkill } = require('./skills');
  const skillFiles = list.filter((f) => f && isSkillPath(f.name)).slice(0, MAX_SKILL_FILES);
  const analyses = skillFiles.map((f) => ({ path: String(f.name), analysis: analyseSkill(f.content) }));
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  let total = 0;
  for (const { analysis } of analyses) {
    total += (analysis.signals || []).length;
    for (const k of Object.keys(counts)) counts[k] += (analysis.counts && analysis.counts[k]) || 0;
  }
  const refsScan = discoverRefs(list);
  const worst = analyses.length ? analyses.reduce((x, y) => (y.analysis.score < x.analysis.score ? y : x)) : null;
  const skillScan = {
    ok: true, surface: 'skills-in-repo',
    assessed: analyses.length > 0,
    skillCount: analyses.length,
    skills: analyses.map(({ path, analysis }) => ({ path, name: analysis.name, grade: analysis.grade, score: analysis.score, findings: (analysis.signals || []).length, critical: (analysis.counts || {}).critical || 0 })),
    findings: total, total, counts, critical: counts.critical,
    grade: worst ? worst.analysis.grade : null, score: worst ? worst.analysis.score : null,
    fingerprint: analyses.length ? sha256(analyses.map(({ path, analysis }) => path + ':' + analysis.fingerprint).sort().join('|')) : null,
    analyses,
  };
  return { agentScan, skillScan, refsScan };
}

module.exports = { discoverInRepo, discoverRefs, isAgentCandidate, isSkillPath };
