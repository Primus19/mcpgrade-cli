'use strict';
/**
 * S3-02 repo file-tree walker + S3-06 CLI scan-repo core.
 * Walks a local directory, respects .gitignore (root and nested, including
 * negation), always skips .git, skips binary files by content (NUL byte),
 * enforces a per-file size cap and a total scanned-file cap with a plain
 * truncation note. Findings come from secrets-scan.js scanText, so evidence
 * is provider + truncated sha256 + last 4 only; no raw secret is returned.
 */
const fs = require('fs');
const path = require('path');
const { scanText, MAX_FILE_BYTES } = require('./secrets-scan');
const { scanLocalGitHistory, mergeHistoryFindings } = require('./git-history');
const { classifyIdeConfig, analyseIdeConfigs } = require('./ide-configs');
const { isHfCandidate, analyseHfRefs } = require('./hf-refs');
const { discoverInRepo, isAgentCandidate, isSkillPath } = require('./repo-discovery');

const MAX_FILES_SCANNED = 2000;

function globToRe(pat) {
  let re = '';
  for (let i = 0; i < pat.length; i++) {
    const c = pat[i];
    if (c === '*') { if (pat[i + 1] === '*') { re += '.*'; i++; if (pat[i + 1] === '/') i++; } else re += '[^/]*'; }
    else if (c === '?') re += '[^/]';
    else re += c.replace(/[.+^${}()|[\]\\]/g, '\\$&');
  }
  return new RegExp('^' + re + '$');
}
// rules: {base (relative dir of the .gitignore), re, dirOnly, anchored, neg}
function loadIgnore(dirAbs, baseRel, rules) {
  const f = path.join(dirAbs, '.gitignore');
  let text; try { text = fs.readFileSync(f, 'utf8'); } catch { return; }
  for (let line of text.split(/\r?\n/)) {
    line = line.trim(); if (!line || line.startsWith('#')) continue;
    let neg = false; if (line.startsWith('!')) { neg = true; line = line.slice(1); }
    let dirOnly = false; if (line.endsWith('/')) { dirOnly = true; line = line.slice(0, -1); }
    const anchored = line.includes('/');
    if (line.startsWith('/')) line = line.slice(1);
    if (!line) continue;
    rules.push({ base: baseRel, re: globToRe(line), dirOnly, anchored, neg });
  }
}
function isIgnored(rel, isDir, rules) {
  let ignored = false;
  for (const r of rules) {
    if (r.dirOnly && !isDir) continue;
    let sub = rel;
    if (r.base) { if (!rel.startsWith(r.base + '/')) continue; sub = rel.slice(r.base.length + 1); }
    const target = r.anchored ? sub : sub.split('/').pop();
    // A non-anchored pattern also matches any leading directory component.
    const hit = r.re.test(target) || (!r.anchored && sub.split('/').some(p => r.re.test(p)));
    if (hit) ignored = !r.neg;
  }
  return ignored;
}

function scanRepo(root, opts = {}) {
  const maxFiles = opts.maxFiles || MAX_FILES_SCANNED;
  const maxBytes = opts.maxFileBytes || MAX_FILE_BYTES;
  const abs = path.resolve(root);
  const st = fs.statSync(abs); // throws for missing path; caller maps to exit 2
  if (!st.isDirectory()) { const e = new Error('Not a directory: ' + root); e.code = 'NOT_A_DIRECTORY'; throw e; }
  const findings = []; const ideFiles = []; const hfFiles = []; const discoveryFiles = []; let filesScanned = 0, truncated = false;
  function walk(dirAbs, rel) {
    const rules = [];
    // Collect ignore rules from root down to this dir each walk is wasteful;
    // rules are accumulated by the recursive caller via closure below.
    walkWith(dirAbs, rel, rules);
  }
  function walkWith(dirAbs, rel, inherited) {
    const rules = inherited.slice();
    loadIgnore(dirAbs, rel, rules);
    let entries; try { entries = fs.readdirSync(dirAbs, { withFileTypes: true }); } catch { return; }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const ent of entries) {
      if (filesScanned >= maxFiles) { truncated = true; return; }
      const childRel = rel ? rel + '/' + ent.name : ent.name;
      if (ent.name === '.git') continue;
      if (ent.isDirectory()) {
        if (isIgnored(childRel, true, rules)) continue;
        walkWith(path.join(dirAbs, ent.name), childRel, rules);
      } else if (ent.isFile()) {
        if (isIgnored(childRel, false, rules)) continue;
        let buf; try { buf = fs.readFileSync(path.join(dirAbs, ent.name)); } catch { continue; }
        if (buf.length > maxBytes) { truncated = true; continue; }
        if (buf.includes(0)) continue; // binary by content, not extension
        filesScanned++;
        const text = buf.toString('utf8');
        findings.push(...scanText(childRel, text));
        if (classifyIdeConfig(childRel)) ideFiles.push({ name: childRel, content: text });
        if (isHfCandidate(childRel, text)) hfFiles.push({ name: childRel, content: text });
        discoveryFiles.push({ name: childRel, content: text });
      }
    }
  }
  walk(abs, '');
  // Epic 7: git-history pass. A secret deleted from the working tree is
  // still live in history; scan commit patches too and merge in the
  // history-only findings (secrets still in the tree are not duplicated).
  let historyScanned = false, historyCommits = 0, historyTotal = 0;
  if (!opts.skipHistory) {
    const hist = scanLocalGitHistory(abs, opts.historyOpts || {});
    historyScanned = hist.scanned; historyCommits = hist.commits;
    const added = mergeHistoryFindings(findings, hist.findings);
    historyTotal = added.length;
    findings.push(...added);
  }
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const x of findings) if (counts[x.severity] != null) counts[x.severity]++;
  const ideScan = analyseIdeConfigs(ideFiles);
  const hfScan = analyseHfRefs(hfFiles);
  const { agentScan, skillScan, refsScan } = discoverInRepo(discoveryFiles);
  return { ok: true, module: 3, root: abs, findings, counts, total: findings.length, filesScanned, truncated, historyScanned, historyCommits, historyTotal, ideScan, ideConfigCount: ideFiles.length, hfScan, hfRefCount: hfFiles.length, agentScan, skillScan, skillCount: skillScan.skillCount, refsScan, refCount: refsScan.refCount,
    note: truncated ? 'Scan truncated: the file-size or total-file cap was hit; not every file was scanned.' : 'Findings show provider, hash and last 4 only.' };
}

function toRepoSarif(result) {
  return { version: '2.1.0', $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    runs: [{ tool: { driver: { name: 'MCPGrade', version: '0.1.0', informationUri: 'https://web-production-31bf69bd.up.railway.app/',
      rules: [...new Set(result.findings.map(f => f.rule))].map(id => ({ id, name: id })) } },
      results: result.findings.map(f => ({ ruleId: f.rule, level: f.severity === 'critical' || f.severity === 'high' ? 'error' : 'warning',
        message: { text: `${f.provider} secret in ${f.file}: ${f.evidence}. ${f.fix}` },
        locations: [{ physicalLocation: { artifactLocation: { uri: f.file }, region: { startLine: f.line || 1 } } }] })) }] };
}
module.exports = { scanRepo, toRepoSarif, MAX_FILES_SCANNED };
