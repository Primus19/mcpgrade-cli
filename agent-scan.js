'use strict';
/**
 * Ecosystem coverage 3a: AI agent framework config scanning.
 *
 * Grades agent definitions and framework code/config files for
 * LangChain / LangGraph, CrewAI and AutoGen (plus generic agent
 * files) with deterministic rules only, per the grade guard:
 * hardcoded credentials (via the Module 3 secrets engine, redacted),
 * local/unsandboxed code executors, unsafe deserialisation entry
 * points (pickle, yaml.load without SafeLoader, dangerous FAISS /
 * retriever loaders: CVE-2025-68664, CVE-2025-64439, CVE-2024-5998
 * family), missing human approval, wildcard tool access, unbounded
 * autonomy and unpinned framework versions.
 *
 * Scoring mirrors the other modules: start 100, deduct critical 20,
 * high 10, medium 5, low 2, same grade bands. Evidence is an excerpt
 * passed through the secret scrubber; a raw secret value is never
 * returned. The fingerprint hashes the file text, so a changed agent
 * config is drift like a changed MCP config.
 */
const crypto = require('crypto');
const { scrubSecretText } = require('./engine');
const { scanText } = require('./secrets-scan');

const WEIGHTS = { critical: 20, high: 10, medium: 5, low: 2 };
function gradeFor(score) { if (score >= 90) return 'A'; if (score >= 75) return 'B'; if (score >= 60) return 'C'; if (score >= 40) return 'D'; return 'F'; }
function sha256(s) { return crypto.createHash('sha256').update(String(s)).digest('hex'); }
function excerpt(text, idx, len) { const at = Math.max(0, idx - 30); return scrubSecretText(String(text).slice(at, idx + len + 50)).replace(/\s+/g, ' ').trim().slice(0, 160); }

function detectFramework(text, name) {
  const t = String(text || ''); const n = String(name || '').toLowerCase();
  if (/crewai|from\s+crewai|import\s+crewai/i.test(t) || /crew\.ya?ml$/.test(n)) return 'CrewAI';
  if (/langgraph/i.test(t)) return 'LangGraph';
  if (/langchain|AgentExecutor|create_react_agent|create_openai_functions_agent/i.test(t) || /langchain/.test(n)) return 'LangChain';
  if (/autogen|ConversableAgent|AssistantAgent|UserProxyAgent|pyautogen/i.test(t) || /autogen/.test(n)) return 'AutoGen';
  if (/\bagent\b/i.test(t) && /(tools?\s*[:=]|max_iter|max_iterations|human_input)/i.test(t)) return 'Generic agent';
  return null;
}

const RULES = [
  { id: 'AGENT_CODE_EXECUTOR', severity: 'critical', title: 'Local or unsandboxed code executor runs generated code on the host',
    fix: 'Run generated code only in a sandbox or container (for example AutoGen code_execution_config with use_docker true), never directly on the host.',
    patterns: [/LocalCommandLineCodeExecutor/, /PythonCodeExecutor\s*\(/, /CodeInterpreterTool/, /code_execution_config\s*[:=]\s*\{[^}]*use_docker\s*[:=]\s*(False|false)/s, /allow_code_execution\s*[:=]\s*(True|true)/, /unsafe_mode\s*[:=]\s*(True|true)/] },
  { id: 'AGENT_UNSAFE_DESERIALIZATION', severity: 'critical', title: 'Unsafe deserialisation of untrusted data (pickle or unsafe loader)',
    fix: 'Never unpickle or unsafely load untrusted data. Use a safe loader with an explicit allowlist, and set allow_dangerous_deserialization only for trusted, locally produced artifacts.',
    patterns: [/pickle\.(loads|load)\s*\(/, /\bdill\.loads\s*\(/, /\bmarshal\.loads\s*\(/, /allow_dangerous_deserialization\s*[:=]\s*(True|true)/, /yaml\.load\s*\((?![^)]*SafeLoader)/, /\.load_local\s*\([^)]*allow_dangerous_deserialization\s*=\s*True/] },
  { id: 'AGENT_NO_HUMAN_APPROVAL', severity: 'high', title: 'Agent can act without human approval',
    fix: 'Add a human approval step before consequential tool calls (AutoGen human_input_mode ALWAYS, LangGraph interrupt / human-in-the-loop, or an explicit approval gate).',
    patterns: [/human_input_mode\s*[:=]\s*["']?NEVER/i, /human[-_ ]?(in[-_ ]the[-_ ]loop|approval|input)\s*[:=]\s*(False|false|none)/i] },
  { id: 'AGENT_WILDCARD_TOOLS', severity: 'high', title: 'Wildcard or unrestricted tool access',
    fix: 'List the exact tools this agent may use. Never grant wildcard or all-tools access.',
    patterns: [/tools?\s*[:=]\s*\[?\s*["']\*["']/, /allowed_tools\s*[:=]\s*["']\*["']/, /tool_access\s*[:=]\s*["'](all|unrestricted)["']/i] },
  { id: 'AGENT_UNBOUNDED_AUTONOMY', severity: 'medium', title: 'No iteration or turn limit on autonomous runs',
    fix: 'Set an explicit iteration / turn limit (max_iterations, max_iter or max_turns) appropriate to the task.',
    patterns: [/max_(iterations|iter|turns|rounds)\s*[:=]\s*(None|unlimited|-1\b|999+|1000\b)/i] },
  { id: 'AGENT_UNPINNED_FRAMEWORK', severity: 'medium', title: 'Agent framework version is not pinned',
    fix: 'Pin the framework to an exact version (name==x.y.z) so a compromised or breaking release cannot arrive silently.',
    patterns: [/^\s*(langchain|langchain-core|langgraph|crewai|pyautogen|autogen-agentchat)\s*(>=|~=|>|$)/im, /pip\s+install\s+(langchain|crewai|pyautogen|autogen-agentchat)(\s|$)(?!.*==)/i] },
  { id: 'AGENT_VERBOSE_DEBUG', severity: 'low', title: 'Verbose or debug mode left on for an agent',
    fix: 'Turn verbose / debug off outside local development; agent traces can carry prompts, tool arguments and secrets into logs.',
    patterns: [/(Agent|Crew|crew|agent)\s*\([^)]*verbose\s*[:=]\s*(True|true)/s, /verbose\s*[:=]\s*(True|true)/] },
];

function analyseAgentConfig(text, name) {
  const raw = String(text || '');
  const file = String(name || 'agent-config');
  const framework = detectFramework(raw, file);
  const findings = [];
  const seen = new Set();
  const add = (rule, severity, title, fix, idx, len, extra) => {
    const key = rule + '|' + file;
    if (seen.has(key)) return; seen.add(key);
    findings.push({ rule, severity, title, fix, file, evidence: excerpt(raw, idx || 0, len || 20), ...(extra || {}) });
  };
  if (framework) {
    for (const r of RULES) {
      for (const re of r.patterns) { const m = raw.match(re); if (m) { add(r.id, r.severity, r.title, r.fix, m.index, m[0].length, { framework }); break; } }
    }
    // Missing-approval as absence: only when an agent is actually defined
    // and no approval / interrupt token appears anywhere in the file.
    const definesAgent = /(Agent\s*\(|Crew\s*\(|AgentExecutor|ConversableAgent|AssistantAgent|agents\s*:)/.test(raw);
    const hasApproval = /(human_input_mode|human[-_ ]?(in[-_ ]the[-_ ]loop|approval)|interrupt_before|interrupt\s*\(|approval_required|require_approval)/i.test(raw);
    if (definesAgent && !hasApproval && !seen.has('AGENT_NO_HUMAN_APPROVAL|' + file)) {
      add('AGENT_NO_HUMAN_APPROVAL', 'high', 'Agent defined with no human approval step anywhere in the file',
        'Add a human approval step before consequential tool calls (AutoGen human_input_mode ALWAYS, LangGraph interrupt / human-in-the-loop, or an explicit approval gate).', 0, 20, { framework });
    }
    // Unbounded as absence: autonomous agent with no iteration limit named.
    const hasLimit = /(max_iterations|max_iter|max_turns|max_rounds|max_steps)/i.test(raw);
    if (definesAgent && !hasLimit && !seen.has('AGENT_UNBOUNDED_AUTONOMY|' + file)) {
      add('AGENT_UNBOUNDED_AUTONOMY', 'medium', 'Agent defined with no iteration or turn limit named in the file',
        'Set an explicit iteration / turn limit (max_iterations, max_iter or max_turns) appropriate to the task.', 0, 20, { framework });
    }
  }
  for (const s of scanText(file, raw)) {
    add('AGENT_HARDCODED_SECRET', 'critical', 'Hardcoded ' + s.provider + ' credential in an agent file',
      'Rotate this credential and reference it as an environment variable instead of a literal value.', 0, 20, { framework: framework || 'Generic agent', evidenceOverride: s.evidence });
  }
  // evidence override handling (secret evidence is already redacted)
  for (const f of findings) { if (f.evidenceOverride) { f.evidence = f.evidenceOverride; delete f.evidenceOverride; } }
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  let deduct = 0; for (const f of findings) { counts[f.severity]++; deduct += WEIGHTS[f.severity] || 0; }
  const score = Math.max(0, 100 - deduct);
  return { file, framework, grade: gradeFor(score), score, counts, findings, fingerprint: sha256(raw), bytes: Buffer.byteLength(raw, 'utf8') };
}

function scanAgentFiles(files) {
  const list = Array.isArray(files) ? files.slice(0, 50) : [];
  const results = list.filter((f) => f && typeof f.content === 'string').map((f) => analyseAgentConfig(f.content, f.name));
  const assessed = results.filter((r) => r.framework);
  const worst = assessed.length ? assessed.reduce((a, b) => (b.score < a.score ? b : a)) : null;
  const findings = results.flatMap((r) => r.findings);
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) counts[f.severity]++;
  return { ok: true, surface: 'agent-frameworks', results, findings, counts, total: findings.length, filesScanned: results.length, filesAssessed: assessed.length,
    frameworks: [...new Set(assessed.map((r) => r.framework))],
    grade: worst ? worst.grade : null, score: worst ? worst.score : null,
    fingerprint: sha256(results.map((r) => r.file + ':' + r.fingerprint).join('|')),
    note: assessed.length ? 'These findings are in your Issues Inbox. Fix the agent definition, then run the scan again: a finding closes when a re-scan shows it gone.' : 'No LangChain, CrewAI, AutoGen or generic agent definition was recognised in these files, so no grade is given.' };
}

module.exports = { analyseAgentConfig, scanAgentFiles, detectFramework, gradeFor };
