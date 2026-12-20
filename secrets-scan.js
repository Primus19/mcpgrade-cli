'use strict';
/**
 * Module 3: AI secrets scanning (S3-01 inventory + S3-03 detector pack + web surface core).
 *
 * S3-01 INVENTORY of the Module 1 secrets engine (engine.js SECRET_PATTERNS + detectSecret):
 * Existing detectors before Module 3: SECRET_OPENAI (OpenAI), SECRET_ANTHROPIC (Anthropic),
 * SECRET_AWS_ACCESS_KEY (AWS AKIA/ASIA), SECRET_AWS_SECRET_KEY (key-hinted 40-char),
 * SECRET_GITHUB (GitHub), SECRET_DSN_CREDENTIALS (database DSN), SECRET_HARDCODED_PASSWORD
 * (key-hinted), SECRET_GENERIC_LONG_TOKEN (key-hinted). Locations scanned in Module 1:
 * env (flat + nested leaves), args (bare and --key=value), headers. All are covered by the
 * P1-02 redaction fixture set. Gaps this section closes: repo / arbitrary text files (this
 * file, S3-07 web surface; S3-02 walker and S3-06 CLI remain open), AI service keys for
 * Google, Hugging Face and Replicate (added to engine.js patterns + rules.js in this run,
 * so they fire in BOTH MCP configs and text scans), live/dead validation (S3-05, still open,
 * labelled honestly in the UI), generic high-entropy detector (S3-04, built
 * 2026-12-12: low severity only, secret-labelled context required, provider
 * matches never duplicated, pure-hex hashes, UUIDs and fingerprints excluded).
 *
 * Redaction rule everywhere: evidence is provider + sha256 (truncated) + last 4 only.
 * A raw secret value is never returned, stored or logged by this module.
 */
const crypto = require('crypto');
const { SECRET_PATTERNS } = require('./engine');
const { RULES } = require('./rules');

function sha256(s) { return crypto.createHash('sha256').update(String(s)).digest('hex'); }
function last4(s) { return String(s).slice(-4); }
const MAX_FILES = 50;
const MAX_FILE_BYTES = 256 * 1024;

// S3-04 generic high-entropy detector. Fires ONLY when the line carries a
// secret label (key/token/secret/password/auth and friends), so lockfile
// hashes, checksums and fingerprints in ordinary code stay silent. A
// candidate must be 32+ chars, reach Shannon entropy 4.2 bits/char, and mix
// at least 3 character classes. Pure-hex strings (hashes), UUIDs, and any
// span already matched by a provider pattern never fire.
// Severity recalibration, 2026-12-16 (owner auto-discovery order, recorded
// in docs/FEATURE_COMPETITIVE_RUNDOWN.md): this rule was low severity,
// "human review", until GitGuardian raised an incident and emailed the
// owner on the identical string in Primus19/primusall-ebay-nss-bridge
// commit f2588fe1 (tests/test_webhooks.py line 42) while MCPGrade graded
// it low and sent nothing. The finding is now HIGH severity and
// alert-worthy. The false-positive controls that motivated the low grade
// are kept, in this form: the label requirement, the hex / UUID /
// ${VAR} / provider-duplicate exclusions above, and fake-marker awareness:
// a token or line carrying an explicit fake marker (example, dummy,
// fixture, sample, placeholder, changeme, test-token) grades LOW, as a
// likely test value. A test FILE path alone never downgrades: the
// GitGuardian catch was in a test file with a real-looking random value
// and no fake marker, and test files are a common leak path.
const ENTROPY_LABEL_RE = /(api[-_]?key|access[-_]?key|secret|token|password|passwd|credential|private[-_]?key|auth)/i;
const ENTROPY_TOKEN_RE = /[A-Za-z0-9+/=_-]{32,}/g;
function shannonEntropy(s) {
  const freq = {};
  for (const c of s) freq[c] = (freq[c] || 0) + 1;
  let h = 0;
  for (const k of Object.keys(freq)) { const p = freq[k] / s.length; h -= p * Math.log2(p); }
  return h;
}
function isHighEntropyCandidate(tok) {
  if (/^[0-9a-fA-F]+$/.test(tok)) return false; // hex digest / checksum
  if (/^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/.test(tok)) return false; // UUID
  let classes = 0;
  if (/[a-z]/.test(tok)) classes++;
  if (/[A-Z]/.test(tok)) classes++;
  if (/[0-9]/.test(tok)) classes++;
  if (/[+/=_-]/.test(tok)) classes++;
  if (classes < 3) return false;
  return shannonEntropy(tok) >= 4.2;
}
const FAKE_MARKER_RE = /(example|dummy|fixture|sample|placeholder|changeme|test[-_]?token|fake[-_]?token)/i;
function entropySeverity(raw, line) {
  return (FAKE_MARKER_RE.test(raw) || FAKE_MARKER_RE.test(line)) ? 'low' : 'high';
}
function entropyFindings(name, line, idx, matchedSpans) {
  if (!ENTROPY_LABEL_RE.test(line)) return [];
  // JWTs are graded claim-by-claim by keys-posture.js; the generic detector
  // never duplicates them segment by segment.
  const jwtRe = /\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]*)?/g;
  let jm;
  while ((jm = jwtRe.exec(line)) !== null) matchedSpans = matchedSpans.concat([[jm.index, jm.index + jm[0].length]]);
  const out = [];
  const meta = RULES.SECRET_GENERIC_HIGH_ENTROPY || {};
  let m;
  const re = new RegExp(ENTROPY_TOKEN_RE.source, 'g');
  while ((m = re.exec(line)) !== null) {
    const raw = m[0];
    const start = m.index, end = m.index + raw.length;
    if (matchedSpans.some(([a, b]) => start < b && end > a)) continue; // provider finding already covers it
    if (!isHighEntropyCandidate(raw)) continue;
    const sev = entropySeverity(raw, line);
    out.push({
      file: String(name || 'pasted-text'), line: idx + 1, rule: 'SECRET_GENERIC_HIGH_ENTROPY', provider: 'Unknown (possible secret)',
      severity: sev,
      evidence: sev === 'low'
        ? `Possible secret (high entropy, marked as a likely test value), ending ...${last4(raw)}, sha256:${sha256(raw).slice(0, 12)}...`
        : `Possible secret (high entropy), ending ...${last4(raw)}, sha256:${sha256(raw).slice(0, 12)}...`,
      fix: meta.fix || 'Treat it as a secret until checked; if it is a real credential, rotate it and reference it as ${VAR}.'
    });
    if (m.index === re.lastIndex) re.lastIndex++;
  }
  return out;
}

function scanText(name, text) {
  const findings = [];
  const content = String(text == null ? '' : text);
  if (content.includes('\0')) return findings; // binary content check: skip
  const lines = content.split(/\r?\n/);
  lines.forEach((line, idx) => {
    if (/\$\{[A-Za-z_][A-Za-z0-9_]*\}/.test(line) && !/(sk-|AKIA|ghp_|hf_|r8_|AIza)/.test(line)) return;
    const matchedSpans = [];
    for (const p of SECRET_PATTERNS) {
      const re = new RegExp(p.re.source, 'g');
      let m;
      while ((m = re.exec(line)) !== null) {
        const raw = m[0];
        if (raw.includes('${')) continue;
        // Epic 7 double-flag fix (2026-12-17): one key, one finding.
        // Provider patterns overlap (an Anthropic sk-ant- key also matches
        // the generic OpenAI sk- shape). Patterns are ordered specific
        // first, so a match whose span is already covered by an earlier
        // pattern is the same secret, not a second finding.
        if (matchedSpans.some(([a, b]) => m.index < b && m.index + raw.length > a)) {
          if (m.index === re.lastIndex) re.lastIndex++;
          continue;
        }
        matchedSpans.push([m.index, m.index + raw.length]);
        const meta = RULES[p.rule] || {};
        findings.push({
          file: String(name || 'pasted-text'), line: idx + 1, rule: p.rule, provider: p.provider,
          severity: meta.severity || 'critical',
          evidence: `${p.provider} secret, ending ...${last4(raw)}, sha256:${sha256(raw).slice(0, 12)}...`,
          fix: meta.fix || 'Rotate this credential and reference it as an environment variable instead of a literal value.'
        });
        if (m.index === re.lastIndex) re.lastIndex++;
      }
    }
    findings.push(...entropyFindings(name, line, idx, matchedSpans));
  });
  return findings;
}

function scanFiles(files) {
  const list = Array.isArray(files) ? files.slice(0, MAX_FILES) : [];
  const findings = [];
  let truncated = false;
  for (const f of list) {
    if (!f || typeof f.content !== 'string') continue;
    if (Buffer.byteLength(f.content, 'utf8') > MAX_FILE_BYTES) { truncated = true; continue; }
    findings.push(...scanText(f.name, f.content));
  }
  if (Array.isArray(files) && files.length > MAX_FILES) truncated = true;
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const x of findings) if (counts[x.severity] != null) counts[x.severity]++;
  return { ok: true, module: 3, findings, counts, total: findings.length, filesScanned: list.length, truncated,
    note: 'Treat every finding as a live key until you rotate it. Rotate the key, then run the scan again to confirm it is gone.' };
}

module.exports = { scanText, scanFiles, MAX_FILES, MAX_FILE_BYTES };
