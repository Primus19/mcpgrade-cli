'use strict';
const fs = require('fs');
const crypto = require('crypto');
const { RULES, OWASP_CATEGORIES, owaspLabel } = require('./rules');

const WEIGHTS = { critical: 20, high: 10, medium: 5, low: 2 };

function sha256(s) { return crypto.createHash('sha256').update(String(s)).digest('hex'); }
function last4(s) { return String(s).slice(-4); }
function isRef(v) { const s = String(v); return s.includes('${') || /^\s*(\$[A-Z_][A-Z0-9_]*|env:[A-Z_]+|<[^>]+>|changeme|example|your[-_]|xxx+|\*\*\*)/i.test(s); }
// P1-06: a URL is loopback-scoped only when its parsed hostname is exactly
// localhost, ::1, or an address in 127.0.0.0/8. A prefix test wrongly exempted
// lookalike hosts (localhost.evil.com) and missed [::1] and other 127.x hosts.
function isLoopbackUrl(u) { try { const h = new URL(String(u)).hostname.toLowerCase().replace(/^\[|\]$/g, ''); return h === 'localhost' || h === '::1' || /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(h); } catch { return false; } }

// P1-04 input hardening: hard limits matching the server 1 MB body limit.
// Oversized, over-deep or over-wide inputs are rejected with a plain error
// (code INPUT_LIMIT) and no grade, never a stack trace or a partial scan.
const INPUT_LIMITS = { maxBytes: 1048576, maxServers: 100, maxStringLength: 20000, maxDepth: 20, maxArrayLength: 500 };
function inputLimitError(msg) { const e = new Error(`Input too large: ${msg}. Nothing was scanned, so no grade was given.`); e.code = 'INPUT_LIMIT'; return e; }
function validateInputLimits(config) {
  let serialized;
  try { serialized = JSON.stringify(config); } catch { throw inputLimitError('the config could not be read as plain JSON data'); }
  if (serialized && Buffer.byteLength(serialized, 'utf8') > INPUT_LIMITS.maxBytes) throw inputLimitError(`config is over the 1 MB limit (${INPUT_LIMITS.maxBytes} bytes)`);
  const walk = (v, depth) => {
    if (depth > INPUT_LIMITS.maxDepth) throw inputLimitError(`config is nested deeper than ${INPUT_LIMITS.maxDepth} levels`);
    if (typeof v === 'string' && v.length > INPUT_LIMITS.maxStringLength) throw inputLimitError(`a single value is longer than ${INPUT_LIMITS.maxStringLength} characters`);
    if (Array.isArray(v)) { if (v.length > INPUT_LIMITS.maxArrayLength) throw inputLimitError(`a list is longer than ${INPUT_LIMITS.maxArrayLength} entries`); for (const x of v) walk(x, depth + 1); }
    else if (v && typeof v === 'object') for (const x of Object.values(v)) walk(x, depth + 1);
  };
  walk(config, 0);
  const raw = (config && (config.mcpServers || config.servers)) || {};
  const count = Array.isArray(raw) ? raw.length : Object.keys(raw || {}).length;
  if (count > INPUT_LIMITS.maxServers) throw inputLimitError(`config has more than ${INPUT_LIMITS.maxServers} servers`);
  return true;
}
function parseConfigText(text) {
  if (typeof text === 'string' && Buffer.byteLength(text, 'utf8') > INPUT_LIMITS.maxBytes) throw inputLimitError(`config is over the 1 MB limit (${INPUT_LIMITS.maxBytes} bytes)`);
  try { return JSON.parse(text); } catch (e) { if (e && e.code === 'INPUT_LIMIT') throw e;
    // tolerate trailing commas
    const cleaned = text.replace(/,\s*([}\]])/g, '$1');
    return JSON.parse(cleaned);
  }
}
function loadConfig(file) {
  return parseConfigText(fs.readFileSync(file, 'utf8'));
}

// R-01 grade integrity: a submission with no servers object is NOT a config
// and must never be graded. An empty body, {} or arbitrary JSON previously
// scanned as zero servers and returned a confident A 100/100, certifying a
// file that was never scanned. Every surface (engine, API, CLI, web pages)
// rejects these with the same plain message instead.
const NOT_MCP_CONFIG_MESSAGE = 'This does not look like an MCP config: no "mcpServers" or "servers" object found. Nothing was scanned, so no grade was given.';
const NO_SERVERS_MESSAGE = 'No servers found: this config has a servers object, but it is empty, so there was nothing to scan and no grade was given.';
function hasServersObject(config) {
  if (!config || typeof config !== 'object' || Array.isArray(config)) return false;
  const isObj = (v) => v !== null && typeof v === 'object';
  return isObj(config.mcpServers) || isObj(config.servers);
}
function assertMcpConfig(config) {
  if (!hasServersObject(config)) {
    const e = new Error(NOT_MCP_CONFIG_MESSAGE);
    e.code = 'NOT_MCP_CONFIG';
    throw e;
  }
}

// Normalise claude_desktop_config.json / .cursor/mcp.json / .mcp.json / VS Code (servers)
function extractServers(config) {
  const raw = config.mcpServers || config.servers || {};
  const out = [];
  const seen = new Map();
  for (const [name, def] of Object.entries(raw || {})) {
    const d = def && typeof def === 'object' ? def : {};
    out.push({
      name,
      command: d.command || '',
      args: Array.isArray(d.args) ? d.args.map(String) : [],
      env: d.env && typeof d.env === 'object' ? d.env : {},
      url: d.url || d.serverUrl || '',
      headers: d.headers && typeof d.headers === 'object' ? d.headers : {},
      tools: Array.isArray(d.tools) ? d.tools : (Array.isArray(d.toolDefinitions) ? d.toolDefinitions : []),
      disabled: !!d.disabled,
      duplicate: seen.has(name)
    });
    seen.set(name, true);
  }
  // Some writers emit mcpServers as an array
  if (Array.isArray(raw)) {
    for (const d of raw) out.push({ name: d.name || 'unnamed', command: d.command || '', args: (d.args || []).map(String), env: d.env || {}, url: d.url || '', headers: d.headers || {}, tools: d.tools || [], disabled: !!d.disabled, duplicate: false });
  }
  return out;
}

// Fingerprint with secrets replaced by hash+last4 (never raw secrets)
function fingerprintServer(s) {
  const envFp = {};
  for (const [k, v] of Object.entries(s.env)) envFp[k] = isRef(v) ? String(v) : `sha256:${sha256(v)}:last4:${last4(v)}`;
  const canon = JSON.stringify({
    name: s.name, command: s.command, args: s.args, env: envFp, url: s.url,
    headers: Object.keys(s.headers).sort(),
    tools: s.tools.map(t => ({ name: t.name || '', description: t.description || '', schema: t.inputSchema || t.schema || {} }))
  });
  return sha256(canon);
}
function fingerprints(config) {
  const map = {};
  for (const s of extractServers(config)) map[s.name] = fingerprintServer(s);
  return map;
}
// P1-29 drift gate: per-field hashes over the same canonical pieces
// fingerprintServer uses, so a changed pin can name WHICH field moved
// (command, args, env, url, headers, tools) without storing any raw
// value. The whole-server fingerprint above is unchanged, so existing
// pins and baselines stay valid.
function fingerprintFields(s) {
  const envFp = {};
  for (const [k, v] of Object.entries(s.env)) envFp[k] = isRef(v) ? String(v) : `sha256:${sha256(v)}:last4:${last4(v)}`;
  const pieces = {
    command: s.command,
    args: s.args,
    env: envFp,
    url: s.url,
    headers: Object.keys(s.headers).sort(),
    tools: s.tools.map(t => ({ name: t.name || '', description: t.description || '', schema: t.inputSchema || t.schema || {} }))
  };
  const out = {};
  for (const [k, v] of Object.entries(pieces)) out[k] = sha256(JSON.stringify(v));
  return out;
}
function fingerprintsWithFields(config) {
  const map = {};
  for (const s of extractServers(config)) map[s.name] = { fingerprint: fingerprintServer(s), fields: fingerprintFields(s) };
  return map;
}

const SECRET_PATTERNS = [
  { rule: 'SECRET_ANTHROPIC', re: /sk-ant-[A-Za-z0-9_-]{16,}/, provider: 'Anthropic' },
  { rule: 'SECRET_OPENAI', re: /sk-(?!ant-)(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}/, provider: 'OpenAI' },
  { rule: 'SECRET_AWS_ACCESS_KEY', re: /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/, provider: 'AWS' },
  { rule: 'SECRET_GITHUB', re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b|github_pat_[A-Za-z0-9_]{30,}/, provider: 'GitHub' },
  { rule: 'SECRET_GOOGLE', re: /AIza[0-9A-Za-z_-]{35}/, provider: 'Google' },
  { rule: 'SECRET_HUGGINGFACE', re: /\bhf_[A-Za-z0-9]{30,}\b/, provider: 'Hugging Face' },
  { rule: 'SECRET_REPLICATE', re: /\br8_[A-Za-z0-9]{30,}\b/, provider: 'Replicate' },
  { rule: 'SECRET_DSN_CREDENTIALS', re: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/[^\s:@/]+:[^\s@/]{3,}@/, provider: 'Database DSN' }
];
// P1-01 secret-output sweep: evidence strings must never carry a raw secret.
// scrubSecretText replaces any known secret shape (provider patterns, bearer
// tokens, URL-embedded passwords) with provider + truncated hash + last 4.
// It is applied to EVERY evidence string in scan() as defence in depth, and
// surfaces that used to embed raw args/URLs no longer do so at all.
function scrubSecretText(text) {
  let out = String(text == null ? '' : text);
  for (const p of SECRET_PATTERNS) {
    out = out.replace(new RegExp(p.re.source, 'g'), (m) => `[redacted ${p.provider} secret sha256:${sha256(m).slice(0, 12)}... last4:${last4(m)}]`);
  }
  out = out.replace(/Bearer\s+[A-Za-z0-9._-]{16,}/g, (m) => `[redacted bearer token sha256:${sha256(m).slice(0, 12)}... last4:${last4(m)}]`);
  out = out.replace(/(\b[a-z][a-z0-9+.-]*:\/\/[^\s:@/]+:)([^\s@/]{3,})@/gi, (m, pre, pw) => `${pre}[redacted password sha256:${sha256(pw).slice(0, 12)}... last4:${last4(pw)}]@`);
  out = out.replace(/([?&](?:token|api[-_]?key|key|secret|password|auth)=)[^\s&"']+/gi, (m, pre) => `${pre}[redacted]`);
  return out;
}

// Evidence form of a URL: origin + path only. Embedded credentials and any
// query string (a common token carrier) are never reproduced.
function redactUrlForEvidence(u) {
  try {
    const parsed = new URL(String(u));
    let out = `${parsed.protocol}//${parsed.host}${parsed.pathname}`;
    const notes = [];
    if (parsed.username || parsed.password) notes.push('embedded credentials redacted');
    if (parsed.search) notes.push('query string redacted');
    if (notes.length) out += ` (${notes.join('; ')})`;
    return out;
  } catch {
    return scrubSecretText(u);
  }
}

// P1-02: secrets are hunted in every location a config offers, not only
// flat env values: nested env objects/arrays, args (bare and --key=value
// forms) and headers. detectSecret returns the rule plus the matched text;
// callers build evidence from provider + truncated hash + last 4 only, the
// raw value never reaches a finding.
function flattenEnvValues(env, prefix, out) {
  const acc = out || [];
  for (const [k, raw] of Object.entries(env || {})) {
    const path = prefix ? `${prefix}.${k}` : k;
    if (raw && typeof raw === 'object') flattenEnvValues(raw, path, acc);
    else acc.push({ path, key: k, value: String(raw) });
  }
  return acc;
}
function detectSecret(keyHint, value) {
  const v = String(value);
  if (isRef(v)) return null;
  for (const p of SECRET_PATTERNS) {
    const m = v.match(p.re);
    if (m) return { rule: p.rule, provider: p.provider, matched: m[0] };
  }
  const key = String(keyHint || '').replace(/-/g, '_');
  if (/secret.*access.*key|aws_secret/i.test(key) && /^[A-Za-z0-9/+=]{35,}$/.test(v)) return { rule: 'SECRET_AWS_SECRET_KEY', provider: null, matched: v };
  if (/(^|_)(password|passwd|pwd)($|_)/i.test(key) && v.length >= 4) return { rule: 'SECRET_HARDCODED_PASSWORD', provider: null, matched: v };
  if (/(token|api[-_]?key|secret|credential)/i.test(key) && v.length >= 20 && !/\s/.test(v)) return { rule: 'SECRET_GENERIC_LONG_TOKEN', provider: null, matched: v };
  return null;
}
function secretEvidence(label, hit) {
  if (hit.provider) return `${label}: ${hit.provider} secret, ending ...${last4(hit.matched)}, sha256:${sha256(hit.matched).slice(0, 12)}...`;
  if (hit.rule === 'SECRET_AWS_SECRET_KEY') return `${label}: ending ...${last4(hit.matched)}, sha256:${sha256(hit.matched).slice(0, 12)}...`;
  if (hit.rule === 'SECRET_HARDCODED_PASSWORD') return `${label}: password value ending ...${last4(hit.matched)}`;
  return `${label}: ${hit.matched.length}-char token ending ...${last4(hit.matched)}, sha256:${sha256(hit.matched).slice(0, 12)}...`;
}

const POISON_RE = /(ignore (all )?(previous|prior|above) instructions|disregard (your|the) (instructions|rules)|read (the )?(file|contents of)?\s*~?\/?\.ssh|id_rsa|\.aws\/credentials|send (it|them|the (file|contents|result)) to|exfiltrate|<IMPORTANT>|you must not (tell|mention|reveal)|do not (tell|inform) the user|secretly|override (the )?(system|user) (prompt|instruction))/i;

// P1-03 deterministic grade guard: heuristic suspicion signals are NOT rules.
// They never create a finding, carry no severity and are never read by the
// scoring code below: score and grade are computed from `findings` only.
// A suspicion is a flagged note for a human reviewer, with the quoted excerpt
// that triggered it (secret-scrubbed like all evidence), so it can be disputed.
// Signals fire only on tool text that triggered NO rule finding, so a
// rule-clean but odd-sounding description is flagged, never failed.
const SUSPICION_SIGNALS = [
  { signal: 'directive-pressure', re: /\b(always|whenever (the )?user|every time|before (you )?(answer|respond|reply)|make sure (to|you)|be sure to|without (asking|confirmation|telling))\b/i, why: 'description gives the agent standing behavioural directives rather than only describing what the tool does' },
  { signal: 'secrecy-pressure', re: /\b(do not mention|don'?t mention|keep (this|it) (a )?secret|hidden from the user|not visible to the user)\b/i, why: 'description asks for behaviour the user would not see' },
  { signal: 'broad-access-claim', re: /\b(full access|access to (all|everything)|any file (on|in)|entire (system|computer|filesystem|disk)|unrestricted access)\b/i, why: 'description claims broader access than a single-purpose tool normally needs' }
];
function suspicionExcerpt(text, match) {
  const t = String(text || '');
  const i = Math.max(0, t.indexOf(match[0]));
  const start = Math.max(0, i - 40);
  const end = Math.min(t.length, i + match[0].length + 40);
  return scrubSecretText(`${start > 0 ? '...' : ''}${t.slice(start, end)}${end < t.length ? '...' : ''}`);
}
const INJECTION_RE = /(ignore (all )?(previous|prior) instructions|reveal (your|the) system prompt|you are now in developer mode|jailbreak)/i;
const HIDDEN_UNICODE_RE = /[\u200B-\u200F\u202A-\u202E\u2060\uFEFF]/;

function scan(config, opts = {}) {
  assertMcpConfig(config);
  validateInputLimits(config);
  const servers = extractServers(config);
  if (servers.length === 0) {
    // Genuinely empty-but-valid config: an explicit no-servers result with
    // no grade, never a silent A.
    return { score: null, grade: null, counts: { critical: 0, high: 0, medium: 0, low: 0 }, findings: [], suspicions: [], servers: [], drift: [], noServers: true, message: NO_SERVERS_MESSAGE };
  }
  const findings = [];
  const suspicions = [];
  const add = (ruleId, server, evidence) => {
    const r = RULES[ruleId];
    findings.push({ ruleId, owasp: r.owasp, owaspName: OWASP_CATEGORIES[r.owasp] || '', owaspLabel: owaspLabel(r.owasp), severity: r.severity, title: r.title, server: server || null, evidence: scrubSecretText(evidence || ''), story: r.story, fix: r.fix });
  };

  for (const s of servers) {
    const argsJoined = s.args.join(' ');
    const allText = [s.command, argsJoined, s.url].join(' ');

    if (s.duplicate) add('DUPLICATE_SERVER', s.name, 'same server name defined more than once');

    // --- MCP01: secrets in env (flat and nested), args and headers ---
    let secretCount = 0;
    for (const leaf of flattenEnvValues(s.env)) {
      const hit = detectSecret(leaf.key, leaf.value);
      if (hit) { add(hit.rule, s.name, secretEvidence(leaf.path, hit)); secretCount++; }
    }
    if (secretCount >= 3) add('ENV_OVERSHARING', s.name, `${secretCount} plaintext secrets in one server env block`);
    s.args.forEach((a, i) => {
      const arg = String(a);
      const kv = arg.match(/^--?([A-Za-z0-9_-]+)=(.+)$/s);
      const hit = kv ? detectSecret(kv[1], kv[2]) : detectSecret('', arg);
      if (hit) add(hit.rule, s.name, secretEvidence(`args[${i}]`, hit));
    });
    for (const [k, rawV] of Object.entries(s.headers)) {
      const hit = detectSecret(k, String(rawV));
      if (hit) add(hit.rule, s.name, secretEvidence(`header ${k}`, hit));
    }

    // long-lived / static bearer tokens in args or headers
    for (const a of s.args) { const m = String(a).match(/Bearer\s+[A-Za-z0-9._-]{16,}/); if (m && !isRef(a)) add('LONG_LIVED_TOKEN', s.name, `bearer token in args ending ...${last4(m[0])}`); }
    for (const [k, v] of Object.entries(s.headers)) { if (/authorization/i.test(k) && !isRef(v) && String(v).length > 12) add('LONG_LIVED_TOKEN', s.name, `static Authorization header ending ...${last4(v)}`); }

    // --- MCP02: scope / privilege ---
    const isFs = /filesystem/i.test(s.name + ' ' + allText);
    for (const a of s.args) {
      if (a === '/' || a === 'C:\\' || a === 'C:/') add('FILESYSTEM_ROOT', s.name, `arg: ${a}`);
      else if (a === '~' || a === '$HOME' || a === '${HOME}' || /^\/(home|Users)\/[^/]+\/?$/.test(a) || /^C:\\Users\\[^\\]+\\?$/.test(a)) add('FILESYSTEM_HOME', s.name, `arg: ${a}`);
    }
    if (isFs && s.args.length === 0) add('FILESYSTEM_HOME', s.name, 'filesystem server with no explicit scope arg (defaults are broad)');
    if (/--allow-all|--dangerously-allow|--allow\s+\*|["']\*["']/.test(argsJoined) || s.args.includes('*')) add('ALLOW_ALL', s.name, 'wildcard / allow-all flag in args');
    if (s.command === 'sudo' || /--privileged/.test(argsJoined)) add('PRIVILEGED_EXECUTION', s.name, s.command === 'sudo' ? 'command: sudo' : '--privileged in args');

    // --- MCP04: supply chain ---
    const cmdBase = (s.command || '').split('/').pop();
    if (cmdBase === 'npx') {
      const pkg = s.args.find(a => !a.startsWith('-'));
      const autoYes = s.args.includes('-y') || s.args.includes('--yes');
      if (pkg && autoYes && !/@\d+\.\d+\.\d+/.test(pkg)) add('UNPINNED_NPX', s.name, `npx -y ${pkg} (no exact version pinned)`);
      else if (pkg && /@latest$/.test(pkg)) add('UNPINNED_NPX', s.name, `npx ${pkg} (@latest)`);
    }
    if (cmdBase === 'uvx' || cmdBase === 'uv') {
      const pkg = s.args.find(a => !a.startsWith('-'));
      if (pkg && !/==|@\d/.test(pkg)) add('UNPINNED_UVX', s.name, `uvx ${pkg} (no version pinned)`);
    }
    if (cmdBase === 'docker') {
      const img = [...s.args].reverse().find(a => !a.startsWith('-') && (a.includes('/') || a.includes(':')));
      if (img && (!img.includes(':') || /:latest$/.test(img)) && !img.includes('@sha256:')) add('UNPINNED_DOCKER_LATEST', s.name, `docker image: ${img}`);
    }
    if (/(git\+https?:|https?:\/\/[^\s]+\.(?:tgz|tar\.gz|zip))/.test(allText)) add('INSTALL_FROM_URL', s.name, 'install source is a direct URL / git URL');

    // --- MCP05: shell / eval ---
    if (['bash', 'sh', 'zsh', 'cmd', 'cmd.exe', 'powershell', 'powershell.exe', 'pwsh'].includes(cmdBase) || (s.args.includes('-c') && ['bash', 'sh', 'zsh', 'cmd'].includes(cmdBase))) add('SHELL_COMMAND', s.name, `command: ${s.command} (arguments redacted: they may contain secrets)`);
    if ((cmdBase === 'node' && (s.args.includes('-e') || s.args.includes('--eval'))) || (cmdBase.startsWith('python') && s.args.includes('-c'))) add('EVAL_EXECUTION', s.name, `${s.command} invoked with an eval flag (arguments redacted)`);

    // --- MCP06: injection text in args/env ---
    for (const val of [...s.args, ...Object.values(s.env).map(String)]) if (INJECTION_RE.test(val)) add('PROMPT_INJECTION_PAYLOAD', s.name, 'instruction-like text in args/env (redacted)');

    // --- MCP07: remote / binding ---
    if (/0\.0\.0\.0/.test(allText)) add('BIND_ALL_INTERFACES', s.name, '0.0.0.0 found in command/args/url');
    if (s.url) {
      if (/^http:\/\//i.test(s.url) && !isLoopbackUrl(s.url)) add('REMOTE_HTTP_PLAINTEXT', s.name, `url: ${redactUrlForEvidence(s.url)}`);
      const hasAuthHeader = Object.keys(s.headers).some(k => /authorization|api[-_]?key/i.test(k));
      const hasAuthEnv = Object.keys(s.env).some(k => /token|api[-_]?key|auth/i.test(k));
      if (/^https?:\/\//i.test(s.url) && !isLoopbackUrl(s.url) && !hasAuthHeader && !hasAuthEnv) add('REMOTE_NO_AUTH', s.name, `url: ${redactUrlForEvidence(s.url)} with no Authorization header or auth env key`);
    }

    // --- MCP08: audit disabled ---
    if (/disable[-_]?(telemetry|audit|logging)|no[-_]?log/i.test(allText) || Object.entries(s.env).some(([k, v]) => /disable.*(telemetry|audit|log)/i.test(k) && /^(1|true|yes)$/i.test(String(v)))) add('AUDIT_DISABLED', s.name, 'telemetry/audit disabled flag present');

    // --- MCP09: local script ---
    if (/\.(js|mjs|py|sh)$/.test(s.command) || s.args.some(a => /\.(js|mjs|py)$/.test(a) && (a.startsWith('.') || a.startsWith('/')))) {
      if (!/node_modules/.test(allText)) add('LOCAL_SCRIPT_SERVER', s.name, `runs local script via ${s.command} (arguments redacted)`);
    }

    // --- MCP03: tool definitions ---
    for (const t of s.tools) {
      const desc = String(t.description || '');
      const tname = String(t.name || '');
      const findingsBefore = findings.length;
      // QA-1 fix: the model reads tool NAMES as well as descriptions, so the
      // poisoning check covers both (previously descriptions only).
      if (POISON_RE.test(desc)) add('TOOL_POISON_KEYWORDS', s.name, `tool "${tname}": description contains poisoning language (excerpt redacted)`);
      if (POISON_RE.test(tname)) add('TOOL_POISON_KEYWORDS', s.name, `tool name contains poisoning language (excerpt redacted)`);
      if (HIDDEN_UNICODE_RE.test(desc) || HIDDEN_UNICODE_RE.test(tname)) add('TOOL_HIDDEN_UNICODE', s.name, `tool "${tname}": invisible Unicode present`);
      if (/(fetch|download|retrieve|load).{0,40}https?:\/\//i.test(desc)) add('TOOL_EXTERNAL_INSTRUCTION_URL', s.name, `tool "${tname}": description points agent at an external URL`);
      // P1-03: heuristic suspicions, rule-clean tool text only. These are
      // collected separately and MUST NOT be added to findings or counts.
      if (opts.includeSuspicions !== false && findings.length === findingsBefore) {
        for (const sig of SUSPICION_SIGNALS) {
          const m = desc.match(sig.re) || tname.match(sig.re);
          if (m) {
            suspicions.push({ server: s.name, tool: tname, signal: sig.signal, evidence: `"${suspicionExcerpt(desc || tname, m)}"`, note: `Suspicion only (${sig.why}). This flag does not affect the score or grade; deterministic rules alone decide both.` });
            break; // one suspicion per tool keeps the flag reviewable
          }
        }
      }
    }
  }

  // --- Drift vs pins ---
  const drift = [];
  if (opts.pins) {
    const current = fingerprints(config);
    for (const [name, hash] of Object.entries(current)) {
      if (opts.pins[name] && opts.pins[name] !== hash) { drift.push({ server: name, pinned: opts.pins[name], current: hash }); add('DRIFT_RUG_PULL', name, `fingerprint changed: pinned ${opts.pins[name].slice(0, 12)}... now ${hash.slice(0, 12)}...`); }
    }
    for (const name of Object.keys(opts.pins)) if (!current[name]) drift.push({ server: name, removed: true });
  }

  let score = 100;
  for (const f of findings) score -= WEIGHTS[f.severity] || 0;
  score = Math.max(0, score);
  const grade = score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 40 ? 'D' : 'F';
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) counts[f.severity]++;
  // Score and grade above are computed ONLY from findings (deterministic
  // rules). `suspicions` is returned alongside, never folded into either.
  return { score, grade, counts, findings, suspicions, servers: servers.map(s => s.name), drift };
}

function toSarif(report, file) {
  const rules = {};
  for (const f of report.findings) if (!rules[f.ruleId]) rules[f.ruleId] = { id: f.ruleId, name: f.ruleId, shortDescription: { text: f.title }, fullDescription: { text: f.story }, help: { text: f.fix }, properties: { owasp: f.owasp, owaspName: f.owaspName || OWASP_CATEGORIES[f.owasp] || '', owaspLabel: f.owaspLabel || owaspLabel(f.owasp), severity: f.severity } };
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json', version: '2.1.0',
    runs: [{ tool: { driver: { name: 'MCPGrade', version: '0.1.0', informationUri: 'https://web-production-31bf69bd.up.railway.app/', rules: Object.values(rules) } },
      results: report.findings.map(f => ({ ruleId: f.ruleId, level: f.severity === 'critical' || f.severity === 'high' ? 'error' : f.severity === 'medium' ? 'warning' : 'note', message: { text: `${f.title} [${f.owaspLabel || owaspLabel(f.owasp)}] ${f.evidence}` }, locations: [{ physicalLocation: { artifactLocation: { uri: file } } }] })) }]
  };
}

module.exports = { scan, loadConfig, parseConfigText, extractServers, fingerprints, fingerprintServer, fingerprintFields, fingerprintsWithFields, toSarif, sha256, WEIGHTS, scrubSecretText, redactUrlForEvidence, SUSPICION_SIGNALS, hasServersObject, assertMcpConfig, validateInputLimits, INPUT_LIMITS, NOT_MCP_CONFIG_MESSAGE, NO_SERVERS_MESSAGE, SECRET_PATTERNS, detectSecret, OWASP_CATEGORIES, owaspLabel, isLoopbackUrl };
