'use strict';
/**
 * Ecosystem coverage 3d: AI keys and tokens posture across repos and configs.
 *
 * Grades the posture of AI credentials found in submitted files using
 * validity-ADJACENT signals only: the key is NEVER sent anywhere, never
 * used, never validated against a provider (live/dead validation is
 * S3-05, built as the separate opt-in key-validation.js module; this
 * posture scan itself stays offline by design). What can be known
 * without using a key:
 *  - it is present in plaintext at all (the Module 3 detectors);
 *  - its format: well-formed for its provider shape, or malformed /
 *    truncated (a broken copy that will fail, or a partial leak);
 *  - reuse: the same key hash in more than one file or location, which
 *    multiplies the blast radius and makes rotation harder;
 *  - privilege hints in the variable or field name beside it (admin,
 *    root, production, service_role, master);
 *  - for JWT-shaped tokens, the claims the token itself carries: the
 *    header alg (alg "none" is critical), the exp claim read WITHOUT
 *    verifying the signature (expired, no expiry, or a validity window
 *    over 90 days from iat). Claims are the token's own statements,
 *    never trusted for access, only reported as posture.
 *  - placeholder / example values, reported at low severity so a scan
 *    full of docs examples is not graded like a real leak.
 *
 * Evidence base (docs/RESEARCH_NOTES.md, 2026-12-12): Stony Brook
 * ContainerBots honeypots (planted AWS keys used in under 8 seconds,
 * every key within 15 minutes) and GitGuardian's AI-agent file counts
 * (31,088 distinct secrets in Claude Code settings.local.json files on
 * GitHub, 5,343 of them valid): a plaintext AI key is live until
 * rotated, and posture (where, how often, how privileged) is what a
 * team can fix before that happens.
 *
 * Evidence is provider + truncated sha256 + last 4 only, everywhere.
 * A raw key value is never returned, stored or logged.
 */
const crypto = require('crypto');
const { scanText } = require('./secrets-scan');
const { scrubSecretText } = require('./engine');

const WEIGHTS = { critical: 20, high: 10, medium: 5, low: 2 };
function gradeFor(score) { if (score >= 90) return 'A'; if (score >= 75) return 'B'; if (score >= 60) return 'C'; if (score >= 40) return 'D'; return 'F'; }
function sha256(s) { return crypto.createHash('sha256').update(String(s)).digest('hex'); }

const PLACEHOLDER_RE = /(api[_-]?key|apikey|token|secret|password)\s*["']?\s*[:=]\s*["']?(your[-_ ]|example|placeholder|changeme|change[-_ ]me|dummy|sample|xxxx|test[-_ ]?key|<[^>]+>)/i;
const PRIVILEGE_RE = /(admin|root|prod(uction)?|master|service[_-]?role|superuser|full[_-]?access)/i;
const JWT_RE = /\beyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*/g;
const TRUNCATED_RE = /\b(sk-(?:proj-)?[A-Za-z0-9_-]{8,19}|sk-ant-[A-Za-z0-9_-]{8,19}|hf_[A-Za-z0-9]{8,19}|r8_[A-Za-z0-9]{8,19})\b/g;

function decodeJwtPart(s) {
  try { return JSON.parse(Buffer.from(String(s).replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8')); } catch { return null; }
}

function analyseKeysInFiles(files, opts = {}) {
  const nowSec = opts.nowSec || Math.floor(Date.now() / 1000);
  const list = (Array.isArray(files) ? files : []).slice(0, 50).filter((f) => f && typeof f.content === 'string');
  const keys = [];       // posture records, redacted only
  const findings = [];
  const seenFinding = new Set();
  const add = (rule, severity, title, fix, evidence) => {
    const k = rule + '|' + evidence;
    if (seenFinding.has(k)) return; seenFinding.add(k);
    findings.push({ rule, severity, title, fix, evidence: scrubSecretText(String(evidence || '')).slice(0, 220) });
  };

  const byHash = new Map(); // hash -> {provider, locations:Set, evidence}
  for (const f of list) {
    const name = String(f.name || 'file');
    const lines = String(f.content).split(/\r?\n/);
    for (const s of scanText(name, f.content)) {
      const m = /sha256:([0-9a-f]{12})/.exec(s.evidence || '');
      const hash = m ? m[1] : sha256(s.evidence).slice(0, 12);
      const rec = byHash.get(hash) || { provider: s.provider, hash, evidence: s.evidence, locations: new Set(), privilege: false };
      rec.locations.add(name + ':' + s.line);
      const lineText = lines[s.line - 1] || '';
      if (PRIVILEGE_RE.test(lineText)) rec.privilege = true;
      byHash.set(hash, rec);
      add('KEY_PLAINTEXT_EXPOSED', 'critical', 'Plaintext ' + s.provider + ' key in ' + name,
        'Rotate this key now and reference its replacement as an environment variable. Harvesting bots use planted keys within seconds of exposure, so a committed key is live until rotated.',
        s.evidence + ' at ' + name + ':' + s.line);
      if (PRIVILEGE_RE.test(lineText)) {
        add('KEY_HIGH_PRIVILEGE_NAME', 'high', s.provider + ' key sits beside a high-privilege name in ' + name,
          'Give agents and apps a scoped, least-privilege key. A key named or scoped admin, root, production or service_role turns one leak into full account access.',
          s.evidence + ' at ' + name + ':' + s.line + ' (privilege hint in the field name)');
      }
    }
    // Placeholder values: posture noise, low only.
    lines.forEach((line, idx) => {
      if (PLACEHOLDER_RE.test(line)) {
        add('KEY_PLACEHOLDER_VALUE', 'low', 'Placeholder or example credential value in ' + name,
          'Placeholders are not leaks, but keep them clearly fake: a realistic-looking example value trains people to paste real keys in the same place.',
          'Placeholder-shaped value at ' + name + ':' + (idx + 1) + ' (value not recorded)');
      }
      // Truncated provider-shaped fragments not already detected as full keys.
      let tm; const re = new RegExp(TRUNCATED_RE.source, 'g');
      while ((tm = re.exec(line)) !== null) {
        const frag = tm[1];
        const already = scanText(name, frag).length > 0;
        if (!already) {
          add('KEY_MALFORMED_OR_TRUNCATED', 'medium', 'Malformed or truncated key fragment in ' + name,
            'This fragment matches a provider key prefix but is too short to be a working key: either a partial leak (rotate the full key it came from) or a broken copy that will fail at runtime. Remove it either way.',
            'Fragment ending ...' + frag.slice(-4) + ', sha256:' + sha256(frag).slice(0, 12) + '... at ' + name + ':' + (idx + 1));
        }
      }
    });
    // JWT-shaped tokens: read the token's own claims, never verify or use it.
    let jm; const jre = new RegExp(JWT_RE.source, 'g');
    while ((jm = jre.exec(f.content)) !== null) {
      const tok = jm[0];
      const parts = tok.split('.');
      const header = decodeJwtPart(parts[0]); const payload = decodeJwtPart(parts[1]);
      if (!header || !payload) continue;
      const ev = 'JWT, sha256:' + sha256(tok).slice(0, 12) + '..., ending ...' + tok.slice(-4) + ' in ' + name;
      const rec = byHash.get(sha256(tok).slice(0, 12));
      if (!rec) byHash.set(sha256(tok).slice(0, 12), { provider: 'JWT', hash: sha256(tok).slice(0, 12), evidence: ev, locations: new Set([name]), privilege: false });
      if (String(header.alg || '').toLowerCase() === 'none') {
        add('KEY_JWT_ALG_NONE', 'critical', 'JWT with alg "none" in ' + name, 'Never accept or issue unsigned tokens. Any service trusting an alg-none token accepts forged claims from anyone.', ev + ' (header alg: none)');
      }
      if (typeof payload.exp !== 'number') {
        add('KEY_JWT_NO_EXPIRY', 'medium', 'JWT with no expiry claim in ' + name, 'Issue tokens with a short exp claim. A token with no expiry is a permanent credential if it leaks.', ev + ' (no exp claim)');
      } else if (payload.exp < nowSec) {
        add('KEY_JWT_EXPIRED', 'low', 'Expired JWT still present in ' + name, 'Remove expired tokens from configs and history. The token itself should no longer work, but its claims reveal issuer, subject and scopes.', ev + ' (exp ' + new Date(payload.exp * 1000).toISOString() + ')');
      } else if (typeof payload.iat === 'number' && payload.exp - payload.iat > 90 * 24 * 3600) {
        add('KEY_JWT_LONG_LIVED', 'high', 'Long-lived JWT (validity window over 90 days) in ' + name, 'Shorten token lifetimes and rotate this token. A leaked long-lived token stays usable for months.', ev + ' (window ' + Math.round((payload.exp - payload.iat) / 86400) + ' days)');
      }
    }
  }
  for (const rec of byHash.values()) {
    keys.push({ provider: rec.provider, hash: rec.hash, evidence: rec.evidence, locations: [...rec.locations], locationCount: rec.locations.size, privilegeHint: !!rec.privilege, validity: 'not checked (the key is never used or sent anywhere by this scan)' });
    if (rec.locations.size > 1) {
      add('KEY_REUSED_ACROSS_FILES', 'high', 'The same ' + rec.provider + ' key appears in ' + rec.locations.size + ' locations',
        'Use one scoped key per app or environment and rotate this one: a shared key multiplies the blast radius of any single leak and makes rotation an outage.',
        rec.evidence + ' in ' + [...rec.locations].slice(0, 5).join(', '));
    }
  }
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  let deduct = 0; for (const f of findings) { counts[f.severity]++; deduct += WEIGHTS[f.severity] || 0; }
  const score = Math.max(0, 100 - deduct);
  return {
    ok: true, surface: 'ai-keys-posture', assessed: list.length > 0, filesScanned: list.length,
    keys, keyCount: keys.length, findings, counts, total: findings.length,
    grade: list.length ? gradeFor(score) : null, score: list.length ? score : null,
    fingerprint: sha256(keys.map((k) => k.hash + ':' + k.locationCount + ':' + (k.privilegeHint ? 1 : 0)).sort().join('|') + '|' + findings.map((f) => f.rule).sort().join(',')),
    note: 'Keys are graded on format, reuse, privilege naming and, for JWTs, the claims the token carries about itself. Treat every plaintext key as live until you rotate it, then re-scan to confirm it is gone.',
  };
}
module.exports = { analyseKeysInFiles, gradeFor, decodeJwtPart };
