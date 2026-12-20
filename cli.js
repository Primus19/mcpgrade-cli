#!/usr/bin/env node
'use strict';
const fs = require('fs');
const path = require('path');
const { scan, loadConfig, fingerprints, toSarif, assertMcpConfig } = require('./engine');
const { fixAndRescan } = require('./fixer');
const { scanRepo, toRepoSarif } = require('./repo-scan');
const { checkDrift } = require('./drift-gate');
const { fingerprintsWithFields } = require('./engine');
const { probeTls, combineProbes } = require('./pqc');
const net = require('net');

const PINS_FILE = path.join(process.cwd(), '.mcpgrade-pins.json');

function loadPins() {
  try { const all = JSON.parse(fs.readFileSync(PINS_FILE, 'utf8')); return all; } catch { return {}; }
}
function pinsFor(file) {
  const all = loadPins();
  return all[path.resolve(file)] || null;
}

function humanReport(report, file) {
  const lines = [];
  lines.push(`MCPGrade scan: ${file}`);
  lines.push(`Servers scanned: ${report.servers.length ? report.servers.join(', ') : '(none)'}`);
  lines.push(`GRADE: ${report.grade}  (score ${report.score}/100)`);
  lines.push(`Findings: ${report.findings.length}  critical:${report.counts.critical} high:${report.counts.high} medium:${report.counts.medium} low:${report.counts.low}`);
  if (report.drift.length) lines.push(`DRIFT: ${report.drift.map(d => d.server + (d.removed ? ' (removed)' : '')).join(', ')}`);
  lines.push('');
  if (!report.findings.length) lines.push('No findings. Clean config.');
  for (const f of report.findings) {
    lines.push(`[${f.severity.toUpperCase()}] ${f.ruleId} (${f.owaspLabel || f.owasp}) ${f.title}`);
    lines.push(`  Server: ${f.server || '-'}${f.evidence ? `  Evidence: ${f.evidence}` : ''}`);
    lines.push(`  Why it matters: ${f.story}`);
    lines.push(`  Fix: ${f.fix}`);
    lines.push('');
  }
  return lines.join('\n');
}

function doScan(file, flags) {
  let config;
  try { config = loadConfig(file); } catch (e) { console.error(`Cannot parse ${file}: invalid JSON (parser details withheld so config content is never printed)`); process.exit(2); }
  let report;
  try { report = scan(config, { pins: pinsFor(file) }); } catch (e) {
    if (e && (e.code === 'NOT_MCP_CONFIG' || e.code === 'INPUT_LIMIT')) { console.error(e.message); process.exit(2); }
    throw e;
  }
  if (report.noServers) {
    if (flags.json) console.log(JSON.stringify({ file, ...report }, null, 2));
    else console.log(`MCPGrade scan: ${file}\n${report.message}`);
    process.exit(0);
  }
  if (flags.sarif) console.log(JSON.stringify(toSarif(report, file), null, 2));
  else if (flags.json) console.log(JSON.stringify({ file, ...report }, null, 2));
  else console.log(humanReport(report, file));
  process.exit(report.counts.critical > 0 ? 1 : 0);
}

function doPin(file) {
  let config;
  try { config = loadConfig(file); assertMcpConfig(config); } catch (e) {
    if (e && (e.code === 'NOT_MCP_CONFIG' || e.code === 'INPUT_LIMIT')) { console.error(e.message); process.exit(2); }
    console.error(`Cannot parse ${file}: invalid JSON (parser details withheld so config content is never printed)`); process.exit(2);
  }
  const all = loadPins();
  const withFields = fingerprintsWithFields(config);
  const plain = {};
  for (const [name, v] of Object.entries(withFields)) plain[name] = v.fingerprint;
  all[path.resolve(file)] = plain;
  // Rich block (P1-29): per-field hashes so the drift gate can name the
  // field that moved. The web app's pins import reads this same block.
  if (!all._mcpgrade || typeof all._mcpgrade !== 'object') all._mcpgrade = { version: 1, pins: {} };
  if (!all._mcpgrade.pins || typeof all._mcpgrade.pins !== 'object') all._mcpgrade.pins = {};
  const pinnedAt = new Date().toISOString();
  for (const [name, v] of Object.entries(withFields)) {
    all._mcpgrade.pins[name] = { fingerprint: v.fingerprint, fields: v.fields, pinnedFrom: path.resolve(file), pinnedAt };
  }
  fs.writeFileSync(PINS_FILE, JSON.stringify(all, null, 2));
  const names = Object.keys(plain);
  console.log(`Pinned ${names.length} server(s) for ${file}: ${names.join(', ')}`);
  console.log(`Fingerprints (hashes only, no secrets) saved to ${PINS_FILE}`);
}

// P1-29 drift gate: exit 0 = every pinned server matches, 1 = drift
// (changed, removed or unpinned server), 2 = no pins for this config,
// the file is not an MCP config, or it cannot be parsed. Built for CI:
// commit .mcpgrade-pins.json and run `check` on every build.
function doCheck(file, rest, flags) {
  const pinsIdx = rest.indexOf('--pins');
  const pinsPath = pinsIdx >= 0 && rest[pinsIdx + 1] ? path.resolve(rest[pinsIdx + 1]) : PINS_FILE;
  let config;
  try { config = loadConfig(file); } catch (e) { console.error(`Cannot parse ${file}: invalid JSON (parser details withheld so config content is never printed)`); process.exit(2); }
  let pinsData;
  try { pinsData = JSON.parse(fs.readFileSync(pinsPath, 'utf8')); } catch { console.error(`No pins file found at ${pinsPath}. Run: node cli.js pin ${file}`); process.exit(2); }
  let result;
  try { result = checkDrift(config, pinsData, file); } catch (e) {
    if (e && (e.code === 'NOT_MCP_CONFIG' || e.code === 'INPUT_LIMIT')) { console.error(e.message); process.exit(2); }
    throw e;
  }
  if (!result) { console.error(`No pins recorded for ${file} in ${pinsPath}. Run: node cli.js pin ${file}`); process.exit(2); }
  if (flags.json) { console.log(JSON.stringify({ file, pinsFile: pinsPath, ...result }, null, 2)); process.exit(result.ok ? 0 : 1); }
  console.log(`MCPGrade drift gate: ${file}`);
  console.log(`Pins checked: ${result.checked} (from ${pinsPath})`);
  if (result.ok) { console.log('No drift. Every pinned server matches its approved definition.'); process.exit(0); }
  console.log(`DRIFT: ${result.drift.length} server(s) differ from the pinned definitions:`);
  for (const d of result.drift) {
    if (d.kind === 'changed') console.log(`  [changed] ${d.server}${d.fields.length ? ` - field(s) changed: ${d.fields.join(', ')}` : ''} (pinned ${d.pinned}... now ${d.current}...)`);
    else if (d.kind === 'removed') console.log(`  [removed] ${d.server} - pinned server is no longer in the config`);
    else console.log(`  [unpinned] ${d.server} - server is in the config but was never pinned; pin it or remove it`);
  }
  console.log('To accept the new definitions, review the change, then run: node cli.js pin ' + file);
  process.exit(1);
}

function doFix(file, rest) {
  let config;
  try { config = loadConfig(file); } catch (e) { console.error(`Cannot parse ${file}: invalid JSON (parser details withheld so config content is never printed)`); process.exit(2); }
  const outIdx = rest.indexOf('--out');
  const outFile = outIdx >= 0 ? rest[outIdx + 1] : file.replace(/(\.json)?$/, '.fixed.json');
  const envIdx = rest.indexOf('--env-out');
  const envFile = envIdx >= 0 ? rest[envIdx + 1] : 'mcpgrade.env.example';
  let r;
  try { r = fixAndRescan(config); } catch (e) {
    if (e && (e.code === 'NOT_MCP_CONFIG' || e.code === 'INPUT_LIMIT')) { console.error(e.message); process.exit(2); }
    throw e;
  }
  fs.writeFileSync(outFile, JSON.stringify(r.config, null, 2) + '\n');
  if (r.envVarNames.length) fs.writeFileSync(envFile, '# MCPGrade: fill these in locally, never commit real values\n' + r.envExample);
  console.log(`MCPGrade fix: ${file}`);
  console.log(`GRADE: ${r.before.grade} (${r.before.score}/100) -> ${r.after.grade} (${r.after.score}/100)`);
  console.log(`\nAuto-fixed (${r.autoFixed.length}):`);
  for (const f of r.autoFixed) console.log(`  [${f.server}] ${f.change}`);
  console.log(`\nChanged with note (${r.noted.length}):`);
  for (const f of r.noted) console.log(`  [${f.server}] ${f.change}`);
  console.log(`\nManual fix required (${r.manual.length}):`);
  for (const f of r.manual) console.log(`  [${f.server}] ${f.change}`);
  console.log(`\nRemaining findings after fix: ${r.after.findings.length}  critical:${r.after.counts.critical} high:${r.after.counts.high} medium:${r.after.counts.medium} low:${r.after.counts.low}`);
  for (const f of r.after.findings) console.log(`  [${f.severity.toUpperCase()}] ${f.ruleId} (${f.owaspLabel || f.owasp}) ${f.title} - ${f.server || '-'}`);
  console.log(`\nFixed config written to ${outFile}`);
  if (r.envVarNames.length) console.log(`Env template written to ${envFile} (names only, no secret values)`);
  console.log('Original file was not changed.');
}

function doScanRepo(dir, flags) {
  let r;
  try { r = scanRepo(dir); } catch (e) { console.error(`Cannot scan ${dir}: not a readable directory (details withheld)`); process.exit(2); }
  if (flags.sarif) console.log(JSON.stringify(toRepoSarif(r), null, 2));
  else if (flags.json) console.log(JSON.stringify(r, null, 2));
  else {
    console.log(`MCPGrade repo scan: ${dir}`);
    console.log(`Files scanned: ${r.filesScanned}  Findings: ${r.total}  critical:${r.counts.critical} high:${r.counts.high} medium:${r.counts.medium} low:${r.counts.low}`);
    if (r.historyScanned) console.log(`Git history: ${r.historyCommits} commit(s) scanned, ${r.historyTotal || 0} history-only finding(s)`);
    if (r.truncated) console.log('TRUNCATED: ' + r.note);
    if (!r.findings.length) console.log('No secrets found.');
    for (const f of r.findings) console.log(`[${f.severity.toUpperCase()}] ${f.rule} ${f.file}:${f.line}${f.history ? ' (git history, commit ' + f.commit + ')' : ''}  Evidence: ${f.evidence}\n  Fix: ${f.fix}`);
    if (r.ideScan && r.ideScan.assessed) { console.log(`IDE configs: ${r.ideScan.configCount} (${r.ideScan.clients.join(', ')}) grade ${r.ideScan.grade} ${r.ideScan.score}/100, ${r.ideScan.total} finding(s)`); for (const f of r.ideScan.findings) console.log(`[${f.severity.toUpperCase()}] ${f.rule} ${f.file}  ${f.title}`); }
  }
  process.exit(r.counts.critical > 0 ? 1 : 0);
}

// S2-05: CLI PQC command. Mirrors the server's validatePqcDomain rules and
// its 3-sample conservative grading in handlePqc, so the CLI and the API
// return the same grade fields for the same domain.
function validatePqcDomain(raw) {
  if (!raw || typeof raw !== 'string') return null;
  const d = raw.trim().toLowerCase();
  if (!d || d.length > 253 || /[\s\/:?#@\[\]\\]/.test(d) || d.includes('://') || d.includes(':')) return null;
  if (!/^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(d)) return null;
  if (d === 'localhost' || d.endsWith('.localhost') || d.endsWith('.local') || d.endsWith('.internal')) return null;
  if (net.isIP(d)) return null;
  if (d.startsWith('10.') || d.startsWith('192.168.') || d.startsWith('127.')) return null;
  return d;
}

async function doPqc(rawDomain, flags) {
  const domain = validatePqcDomain(rawDomain);
  if (!domain) { console.error('Enter a valid public domain name only, for example example.com. URLs, paths, ports and private or loopback targets are not allowed.'); process.exit(2); }
  const probes = [];
  for (let i = 0; i < 3; i++) {
    try { probes.push(await probeTls(domain, 443, { timeoutMs: 10000 })); } catch { /* a single successful sample still grades */ }
  }
  if (!probes.length) { console.error('Could not probe that domain. Check the name and that it serves HTTPS on port 443, then try again.'); process.exit(2); }
  const combined = combineProbes(probes);
  const probe = combined.probe;
  const graded = combined.graded;
  const state = graded.keyExchange.score >= 90 && graded.signature.score >= 90 ? 'post-quantum ready' : (graded.score >= 60 ? 'partially ready' : 'not ready');
  const out = { ok: true, domain, grade: graded.grade, score: graded.score, state,
    keyExchangeGrade: graded.keyExchange.grade, keyExchangeScore: graded.keyExchange.score, keyExchangeVerdict: graded.keyExchange.verdict,
    signatureGrade: graded.signature.grade, signatureScore: graded.signature.score, signatureVerdict: graded.signature.verdict,
    protocol: probe.protocol, keyExchangeGroup: probe.keyExchangeGroup, signatureAlgorithm: probe.cert ? probe.cert.signatureAlgorithm : null,
    findings: graded.findings, summary: graded.summary, probedAt: probe.probedAt,
    sampleCount: combined.sampleCount, variance: combined.variance, varianceFields: combined.varianceFields };
  if (flags.json) { console.log(JSON.stringify(out, null, 2)); process.exit(0); }
  console.log(`MCPGrade PQC scan: ${domain}`);
  console.log(`GRADE: ${graded.grade}  (score ${graded.score}/100)  State: ${state}`);
  console.log(`Key exchange: ${graded.keyExchange.grade} (${graded.keyExchange.score}/100) - ${graded.keyExchange.verdict}`);
  console.log(`Signature: ${graded.signature.grade} (${graded.signature.score}/100) - ${graded.signature.verdict}`);
  console.log(`Protocol: ${probe.protocol || 'unknown'}  Key exchange group: ${probe.keyExchangeGroup || 'unknown'}  Signature algorithm: ${out.signatureAlgorithm || 'unknown'}`);
  if (combined.variance) console.log(`Variance: ${combined.varianceNote}`);
  console.log('');
  if (!graded.findings.length) console.log('No findings.');
  for (const f of graded.findings) {
    console.log(`[${f.severity.toUpperCase()}] ${f.id} ${f.message}`);
    console.log(`  Fix: ${f.fix}`);
    console.log('');
  }
  process.exit(0);
}

function usage() {
  console.log(`MCPGrade - MCP & AI-agent config scanner (OWASP MCP Top 10)

Usage:
  node cli.js scan <config-file> [--json] [--sarif]
  node cli.js scan-repo <directory> [--json] [--sarif]
  node cli.js pqc <domain> [--json]
  node cli.js fix <config-file> [--out <fixed-file>] [--env-out <.env.example file>]
  node cli.js pin <config-file>
  node cli.js check <config-file> [--pins <.mcpgrade-pins.json>] [--json]
  node cli.js demo
  node cli.js demo-clean

Exit codes: 0 = no critical findings, 1 = at least one critical finding, 2 = the file is not an MCP config or cannot be parsed.
check mode: 0 = no drift, 1 = drift against the committed pins, 2 = no pins for this config or the file is not an MCP config.`);
}

const [cmd, file, ...rest] = process.argv.slice(2);
const flags = { json: rest.includes('--json'), sarif: rest.includes('--sarif') };
if (cmd === 'pqc' && file) doPqc(file, flags);
else if (cmd === 'scan-repo' && file) doScanRepo(file, flags);
else if (cmd === 'scan' && file) doScan(file, flags);
else if (cmd === 'fix' && file) doFix(file, rest);
else if (cmd === 'pin' && file) doPin(file);
else if (cmd === 'check' && file) doCheck(file, rest, flags);
else if (cmd === 'demo') doScan(path.join(__dirname, 'samples', 'vulnerable.json'), flags);
else if (cmd === 'demo-clean') doScan(path.join(__dirname, 'samples', 'clean.json'), flags);
else { usage(); process.exit(cmd ? 2 : 0); }
