'use strict';
/**
 * CONNECTION LAW (1): GitHub public repository scan.
 * User pastes a public repo URL once; server walks the repo via the GitHub
 * API (repo meta -> git tree -> raw file contents), finds MCP configs and
 * secrets per file, reports with existing engines. Caps: file size, file
 * count, binary skip, .git skip. Nothing stored. Evidence: hash+last4 only.
 */
const https = require('https');
const { scan, parseConfigText, hasServersObject, fingerprints } = require('./engine');
const { scanText } = require('./secrets-scan');
const { scanHistoryCommits, mergeHistoryFindings } = require('./git-history');
const { analyseKeysInFiles } = require('./keys-posture');
const { classifyIdeConfig, analyseIdeConfigs } = require('./ide-configs');
const { isHfCandidate, analyseHfRefs } = require('./hf-refs');
const { discoverInRepo, isAgentCandidate, isSkillPath } = require('./repo-discovery');

const MAX_FILES = 100;
const MAX_FILE_BYTES = 256 * 1024;
const MAX_TREE = 2000;

function parseRepo(input) {
  if (!input || typeof input !== 'string') return null;
  let s = input.trim();
  s = s.replace(/^https?:\/\//i, '').replace(/^www\./i, '');
  if (s.startsWith('github.com/')) s = s.slice('github.com/'.length);
  s = s.replace(/\.git$/i, '').replace(/\/+$/, '');
  const parts = s.split('/').filter(Boolean);
  if (parts.length !== 2) return null;
  const [owner, repo] = parts;
  if (!/^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/.test(owner)) return null;
  if (!/^[A-Za-z0-9._-]{1,100}$/.test(repo) || repo === '.' || repo === '..') return null;
  return { owner, repo };
}
function httpGet(url, headers) {
  return new Promise((resolve, reject) => {
    const req = https.get(url, { headers: Object.assign({ 'User-Agent': 'MCPGrade', Accept: 'application/vnd.github+json' }, headers || {}), timeout: 15000 }, (res) => {
      if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) { res.resume(); return resolve(httpGet(res.headers.location, headers)); }
      const chunks = []; let size = 0;
      res.on('data', (c) => { size += c.length; if (size > 10 * 1024 * 1024) { req.destroy(new Error('response too large')); } else chunks.push(c); });
      res.on('end', () => resolve({ status: res.statusCode, body: Buffer.concat(chunks).toString('utf8') }));
    });
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', reject);
  });
}
async function defaultFetchJson(url) { const r = await httpGet(url); if (r.status !== 200) { const e = new Error('GitHub API returned ' + r.status); e.status = r.status; throw e; } return JSON.parse(r.body); }
async function defaultFetchText(url) { const r = await httpGet(url, { Accept: 'text/plain' }); if (r.status !== 200) throw new Error('GitHub file returned ' + r.status); return r.body; }

function isConfigCandidate(p) { return /\.json$/i.test(p) || /mcp/i.test(p) || /claude_desktop_config/i.test(p); }

/**
 * Shared per-file scan loop (Module 1 configs + Module 3 secrets), used by
 * the public GitHub scan AND by every connector adapter (connectors.js), so
 * a connected repo scans identically to a pasted public one.
 * blobs: [{path, size?}] already capped by the caller. fetchTextForPath(path)
 * returns the file text (or throws). Returns {configs, secretFindings,
 * filesScanned, skipped, truncated}.
 */
async function scanBlobList(blobs, fetchTextForPath, opts = {}) {
  const maxFileBytes = opts.maxFileBytes || MAX_FILE_BYTES;
  const configs = []; const secretFindings = []; const keyFiles = []; const ideFiles = []; const hfFiles = []; const discoveryFiles = []; let filesScanned = 0; let skipped = 0; let truncated = false;
  // NO-PASTE LAW (owner, 2026-12-12): key posture is discovered from the
  // connected repo itself, never pasted. A file is key-bearing when its
  // name says so (.env, settings, credentials, token/key files), when the
  // secrets detectors fire in it, or when it carries a JWT shape.
  const KEY_FILE_NAME = /(^|\/)(\.env[^/]*|[^/]*(settings|credentials|secrets?|tokens?|api[-_]?keys?)[^/]*)$/i;
  const JWT_SHAPE = /eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\./;
  for (const b of blobs) {
    if (typeof b.size === 'number' && b.size > maxFileBytes) { skipped++; truncated = true; continue; }
    let text;
    try { text = await fetchTextForPath(b.path); } catch { skipped++; continue; }
    if (typeof text !== 'string' || text.includes('\0')) { skipped++; continue; }
    if (Buffer.byteLength(text, 'utf8') > maxFileBytes) { skipped++; truncated = true; continue; }
    filesScanned++;
    const fileSecrets = scanText(b.path, text);
    secretFindings.push(...fileSecrets);
    if (keyFiles.length < 30 && (KEY_FILE_NAME.test(b.path) || fileSecrets.length || JWT_SHAPE.test(text))) keyFiles.push({ name: b.path, content: text });
    if (classifyIdeConfig(b.path)) ideFiles.push({ name: b.path, content: text });
    if (isHfCandidate(b.path, text)) hfFiles.push({ name: b.path, content: text });
    discoveryFiles.push({ name: b.path, content: text });
    if (isConfigCandidate(b.path)) {
      try {
        const cfg = parseConfigText(text);
        if (cfg && hasServersObject(cfg)) {
          const has = (cfg.mcpServers && Object.keys(cfg.mcpServers).length) || (cfg.servers && Object.keys(cfg.servers).length) || (Array.isArray(cfg.mcpServers) ? cfg.mcpServers.length : 0);
          if (has) { const r = scan(cfg); configs.push({ file: b.path, grade: r.grade, score: r.score, counts: r.counts, servers: (r.servers || []).map((s) => s.name || s), findings: r.findings, fingerprints: fingerprints(cfg) }); }
        }
      } catch { /* not JSON / not a config: secrets scan above still applies */ }
    }
  }
  const keysScan = analyseKeysInFiles(keyFiles);
  const ideScan = analyseIdeConfigs(ideFiles);
  const hfScan = analyseHfRefs(hfFiles);
  const { agentScan, skillScan, refsScan } = discoverInRepo(discoveryFiles);
  return { configs, secretFindings, filesScanned, skipped, truncated, keysScan, keyFileCount: keyFiles.length, ideScan, ideConfigCount: ideFiles.length, hfScan, hfRefCount: hfFiles.length, agentScan, agentFileCount: discoveryFiles.length, skillScan, skillCount: skillScan.skillCount, refsScan, refCount: refsScan.refCount };
}

async function scanRepo(input, opts = {}) {
  const parsed = parseRepo(input);
  if (!parsed) throw Object.assign(new Error('Enter a public GitHub repository as owner/repo or https://github.com/owner/repo.'), { code: 'BAD_REPO' });
  const fetchJson = opts.fetchJson || defaultFetchJson;
  const fetchText = opts.fetchText || defaultFetchText;
  const { owner, repo } = parsed;
  let meta;
  try { meta = await fetchJson(`https://api.github.com/repos/${owner}/${repo}`); }
  catch (e) { if (e && (e.status === 404 || e.status === 403)) throw Object.assign(new Error('That repository was not found as a public repository. It may be private or the name may be wrong; private repos arrive with GitHub sign-in.'), { code: 'NOT_PUBLIC' }); throw e; }
  if (meta && meta.private) throw Object.assign(new Error('That repository is private. Public repositories only for now; private repos arrive with GitHub sign-in.'), { code: 'PRIVATE_REPO' });
  const branch = (meta && meta.default_branch) || 'main';
  const treeData = await fetchJson(`https://api.github.com/repos/${owner}/${repo}/git/trees/${encodeURIComponent(branch)}?recursive=1`);
  const tree = Array.isArray(treeData.tree) ? treeData.tree.slice(0, MAX_TREE) : [];
  const blobs = tree.filter((t) => t.type === 'blob' && t.path && !t.path.startsWith('.git/') && t.path !== '.git');
  const overCap = treeData.truncated === true || blobs.length > MAX_FILES;
  const chosen = blobs.slice(0, MAX_FILES);
  const scanned = await scanBlobList(chosen, (p) => fetchText(`https://raw.githubusercontent.com/${owner}/${repo}/${encodeURIComponent(branch)}/${p.split('/').map(encodeURIComponent).join('/')}`));
  const { configs, secretFindings } = scanned;
  const filesScanned = scanned.filesScanned; const skipped = scanned.skipped;
  const truncated = overCap || scanned.truncated;
  // Epic 7: git-history pass through the commits API (bounded: newest 20
  // commits, patches only). A secret deleted from the tree is still live
  // in history. Any API failure degrades to no history, never a failed scan.
  let historyScanned = false, historyTotal = 0;
  try {
    const commitsList = await fetchJson(`https://api.github.com/repos/${owner}/${repo}/commits?per_page=20`);
    if (Array.isArray(commitsList) && commitsList.length) {
      const commits = [];
      for (const c of commitsList) {
        if (!c || !c.sha) continue;
        try {
          const detail = await fetchJson(`https://api.github.com/repos/${owner}/${repo}/commits/${encodeURIComponent(c.sha)}`);
          const files = (Array.isArray(detail && detail.files) ? detail.files : [])
            .filter((f) => f && f.filename && typeof f.patch === 'string')
            .map((f) => ({ filename: f.filename, patch: f.patch }));
          if (files.length) commits.push({ sha: c.sha, files });
        } catch { /* one unreadable commit never fails the history pass */ }
      }
      const hist = scanHistoryCommits(commits);
      historyScanned = true;
      const added = mergeHistoryFindings(secretFindings, hist.findings);
      historyTotal = added.length;
      secretFindings.push(...added);
    }
  } catch { /* history is additive: its absence never fails the tree scan */ }
  return { ok: true, connector: 'github', owner, repo, branch, filesScanned, filesConsidered: blobs.length, skipped, truncated, historyScanned, historyTotal,
    configs, secretFindings, secretTotal: secretFindings.length, keysScan: scanned.keysScan, keyFileCount: scanned.keyFileCount, ideScan: scanned.ideScan, ideConfigCount: scanned.ideConfigCount, hfScan: scanned.hfScan, hfRefCount: scanned.hfRefCount, agentScan: scanned.agentScan, skillScan: scanned.skillScan, refsScan: scanned.refsScan,
    note: 'Public repo scanned in memory only, nothing stored by this scan. To watch it continuously, register it under Monitoring: registration pins the current fingerprints as the baseline automatically, the server re-scans hourly, and drift alerts are emailed (or recorded in the delivery log when no email provider is configured).' };
}
module.exports = { parseRepo, scanRepo, scanBlobList, MAX_FILES, MAX_FILE_BYTES, MAX_TREE, isConfigCandidate, defaultFetchJson, defaultFetchText };
