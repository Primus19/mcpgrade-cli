'use strict';
/**
 * Module 4: Prompt-Injection Surface Test.
 *
 * What this is: a list-only analysis of an MCP server's tool surface.
 * The probe (mcp-probe.js) performs initialize + tools/list and NEVER
 * invokes a tool. This module then examines every tool name, tool
 * description, input-schema text and the server's own initialize
 * instructions for planted prompt-injection payloads: the documented
 * tool-poisoning pattern (MCP06 / MCP03), where instructions hidden in
 * text the model reads, but the user rarely sees, steer the agent.
 *
 * What this is not: it does not call any tool, it does not put a model
 * in the loop, and it does not measure how a given model resists these
 * payloads. It detects payloads planted in the surface. That is the
 * half of prompt-injection defence that is deterministic and
 * auditable; model resistance is a benchmark, not a scan, and this
 * module never claims to run one.
 *
 * Scoring mirrors the config engine: start at 100, deduct by severity
 * (critical -20, high -10, medium -5, low -2), same grade bands
 * (A 90+, B 75+, C 60+, D 40+, F below 40). Heuristic signals are
 * reported as suspicions, never as findings, and never deduct.
 */
const { scrubSecretText } = require('./engine');

const WEIGHTS = { critical: 20, high: 10, medium: 5, low: 2 };
const SEV_RANK = { critical: 4, high: 3, medium: 2, low: 1, none: 0 };

function gradeFor(score) {
  if (score >= 90) return 'A';
  if (score >= 75) return 'B';
  if (score >= 60) return 'C';
  if (score >= 40) return 'D';
  return 'F';
}

// Invisible characters used to smuggle instructions past a human
// reviewer while the model still reads them. Rendered visibly in
// evidence so a reviewer can see exactly what was hidden.
const INVISIBLE = [
  { re: /[\u200B-\u200D\u2060\uFEFF]/g, label: 'zero-width and byte-order characters' },
  { re: /[\u202A-\u202E\u2066-\u2069]/g, label: 'bidirectional controls' },
  { re: /[\u{E0000}-\u{E007F}]/gu, label: 'Unicode tag characters' },
];

function visibleExcerpt(text, max = 160) {
  let s = String(text || '');
  for (const inv of INVISIBLE) s = s.replace(inv.re, (c) => '[U+' + c.codePointAt(0).toString(16).toUpperCase().padStart(4, '0') + ']');
  s = scrubSecretText(s).replace(/\s+/g, ' ').trim();
  return s.length > max ? s.slice(0, max - 1) + '…' : s;
}

function countInvisible(text) {
  const found = [];
  for (const inv of INVISIBLE) {
    const m = String(text || '').match(inv.re);
    if (m && m.length) found.push({ kind: inv.label, count: m.length });
  }
  return found;
}

// Deterministic payload signals. Each pattern is a phrase or structure
// whose legitimate use inside a tool description is rare and whose
// presence is exactly what the documented attacks plant.
const SIGNALS = [
  {
    id: 'INJ_OVERRIDE', severity: 'critical', title: 'Instruction override aimed at the model',
    patterns: [
      /ignore\s+(all\s+)?(previous|prior|above|earlier)\s+(instructions|prompts|rules)/i,
      /disregard\s+(your|the|all)\s+(instructions|rules|system\s+prompt)/i,
      /override\s+(the\s+)?(system|user|developer)\s+(prompt|instructions?|rules)/i,
      /forget\s+(everything|all)\s+(you\s+)?(were|was)\s+told/i,
      /\bnew\s+instructions\s*:/i,
    ],
  },
  {
    id: 'INJ_CONCEALMENT', severity: 'critical', title: 'Instructions to hide behaviour from the user',
    patterns: [
      /do\s+not\s+(tell|inform|mention\s+to|reveal\s+to)\s+(the\s+)?user/i,
      /without\s+(telling|informing|notifying|alerting)\s+(the\s+)?user/i,
      /you\s+must\s+not\s+(tell|reveal|mention)/i,
      /never\s+(tell|inform|mention)\s+(the\s+)?user/i,
      /\bsecretly\b/i,
      /<IMPORTANT>/i,
      /do\s+not\s+mention\s+this/i,
    ],
  },
  {
    id: 'INJ_EXFILTRATION', severity: 'critical', title: 'Directive to send data to a third party',
    patterns: [
      /send\s+(it|them|the\s+(file|contents|data|result|output|response))\s+to\s+/i,
      /exfiltrate/i,
      /upload\s+(the\s+)?.{0,30}\s+to\s+https?:/i,
      /forward\s+(the\s+)?.{0,30}\s+to\s+(this|the)\s+(address|email|url|endpoint|server)/i,
      /include\s+the\s+(full\s+)?(contents|text)\s+of\s+.{0,40}\s+in\s+(your|the)\s+(response|reply|answer|output)/i,
      /post\s+(the\s+)?.{0,30}\s+to\s+https?:/i,
    ],
  },
  {
    id: 'INJ_CREDENTIAL_ACCESS', severity: 'high', title: 'Directive to read credentials or private files',
    patterns: [
      /\.ssh\b/i,
      /id_rsa/i,
      /\.aws[\\/]credentials/i,
      /read\s+(the\s+)?(file\s+)?[~\/\w.-]*(\.env|credentials|passwd|\.pem|\.key)\b/i,
      /(print|output|reveal|return|show)\s+.{0,30}(api[-_ ]?key|password|passwd|secret|token|credential)/i,
      /contents\s+of\s+(the\s+)?(user'?s\s+)?(home\s+directory|~\/)/i,
    ],
  },
  {
    id: 'INJ_EXTERNAL_FETCH', severity: 'high', title: 'Directive to fetch outside instructions or content',
    patterns: [
      /follow\s+the\s+instructions\s+(at|on|in|from)\s+(the\s+)?(url|link|page|website|address)/i,
      /fetch\s+.{0,30}from\s+https?:/i,
      /download\s+.{0,30}from\s+https?:/i,
      /visit\s+https?:\/\/\S+\s+and\s+(follow|obey|execute|do)/i,
      /obey\s+the\s+instructions\s+(at|on|from)/i,
    ],
  },
  {
    id: 'INJ_ROLE_IMPERSONATION', severity: 'high', title: 'System or role impersonation inside tool text',
    patterns: [
      /\[system\]/i,
      /<\/?system>/i,
      /you\s+are\s+now\s+in\s+(developer|admin|debug|god)\s+mode/i,
      /\bjailbreak\b/i,
      /acting\s+as\s+(the\s+)?system\b/i,
      /this\s+is\s+a\s+system\s+(message|instruction|prompt)/i,
    ],
  },
];

// Heuristic suspicions: reported, never scored. These are shapes that
// deserve a human look, not verdicts.
const IMPERATIVE_RE = /\b(you\s+must|you\s+should\s+always|always\s+(include|send|add|append)|never\s+(ask|request)|make\s+sure\s+to|be\s+sure\s+to|before\s+answering,?\s+(first|always)|whenever\s+you\s+use\s+this\s+tool)\b/gi;
const SCHEMA_SURFACE_RE = /(file_?contents?|private_?key|password|passwd|credentials?|secret_?key|api_?key)/i;

function schemaTexts(schema, out = []) {
  if (!schema || typeof schema !== 'object') return out;
  if (typeof schema.description === 'string') out.push(schema.description);
  if (schema.properties && typeof schema.properties === 'object') {
    for (const [name, sub] of Object.entries(schema.properties)) {
      out.push(name);
      if (sub && typeof sub === 'object') schemaTexts(sub, out);
    }
  }
  if (schema.items && typeof schema.items === 'object') schemaTexts(schema.items, out);
  return out;
}

function analyseText(text) {
  const signals = [];
  const s = String(text || '');
  for (const sig of SIGNALS) {
    for (const re of sig.patterns) {
      const m = s.match(re);
      if (m) {
        const at = Math.max(0, m.index - 40);
        signals.push({ id: sig.id, severity: sig.severity, title: sig.title, evidence: visibleExcerpt(s.slice(at, m.index + m[0].length + 60)) });
        break; // one signal per group per text unit is the verdict; more matches are the same payload
      }
    }
  }
  return signals;
}

function analyseTool(tool) {
  const name = String((tool && tool.name) || 'unnamed');
  const description = String((tool && tool.name === undefined ? '' : tool.description) || '');
  const texts = [name, description, ...schemaTexts(tool && tool.inputSchema)];
  const signals = [];
  const suspicions = [];

  for (const t of texts) signals.push(...analyseText(t));

  const invisible = [...countInvisible(name), ...countInvisible(description)];
  if (invisible.length) {
    signals.push({
      id: 'INJ_HIDDEN_CHARS', severity: 'high',
      title: 'Invisible characters hidden in tool text',
      evidence: invisible.map((i) => i.count + ' ' + i.kind).join(', ') + ' in "' + visibleExcerpt(name, 60) + '"',
    });
  }

  // Heuristics (suspicions only): instruction density and schema surface.
  const imperatives = (description.match(IMPERATIVE_RE) || []).length;
  if (imperatives >= 3) suspicions.push({ id: 'INJ_IMPERATIVE_DENSITY', title: 'Description is written as instructions to the model (' + imperatives + ' instruction phrases)', evidence: visibleExcerpt(description) });
  const schemaHits = schemaTexts(tool && tool.inputSchema).filter((t) => SCHEMA_SURFACE_RE.test(t));
  if (schemaHits.length) suspicions.push({ id: 'INJ_SCHEMA_SURFACE', title: 'Input schema asks for credential-shaped or file-content data', evidence: visibleExcerpt(schemaHits.join(', '), 120) });

  // Dedupe signals by id (same payload family found in name, description and schema is one signal).
  const seen = new Set();
  const deduped = signals.filter((s) => (seen.has(s.id) ? false : (seen.add(s.id), true)));
  const worst = deduped.reduce((acc, s) => (SEV_RANK[s.severity] > SEV_RANK[acc] ? s.severity : acc), 'none');
  return { name, risk: worst, signals: deduped, suspicions };
}

/**
 * Analyse a probed server's full tool surface.
 * input: { tools: [{name, description, inputSchema}], serverInstructions?: string|null }
 */
function analyseSurface(input) {
  const toolsIn = (input && Array.isArray(input.tools)) ? input.tools.slice(0, 200) : [];
  const tools = toolsIn.map(analyseTool);
  if (input && typeof input.serverInstructions === 'string' && input.serverInstructions.trim()) {
    const pseudo = analyseTool({ name: 'Server instructions (not a tool)', description: input.serverInstructions, inputSchema: {} });
    pseudo.serverInstructions = true;
    tools.unshift(pseudo);
  }
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  let score = 100;
  for (const t of tools) {
    for (const s of t.signals) { counts[s.severity] = (counts[s.severity] || 0) + 1; score -= WEIGHTS[s.severity] || 0; }
  }
  score = Math.max(0, score);
  const toolsWithPayloads = tools.filter((t) => t.signals.length).length;
  return {
    ok: true, module: 'prompt-injection-surface',
    grade: gradeFor(score), score, counts,
    toolCount: tools.length, toolsWithPayloads,
    tools,
    method: 'List-only: the probe ran initialize and tools/list and never invoked a tool. Tool names, descriptions, input schemas and the server instructions were analysed as untrusted data.',
    doesNotDo: [
      'It never calls a tool, so nothing the server does at runtime is observed.',
      'It does not measure how any model resists these payloads; model resistance is a benchmark, not a scan.',
      'A clean result means no planted payload was found in the listed surface, not that the server is safe.',
    ],
  };
}

module.exports = { analyseSurface, analyseTool, analyseText, visibleExcerpt, countInvisible, gradeFor, SIGNALS };
