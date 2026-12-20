'use strict';
// MCPGrade rule definitions. Every rule maps to OWASP MCP Top 10 (2025).
// severity weights live in engine.js.

// Canonical OWASP MCP Top 10 (2025) category names, per PRD_V2.md section 2
// and README.md. Every surface that shows an MCPxx code must pair it with
// the name from this map (R-05 / N-13 / QA-PANEL-22a): no bare codes.
const OWASP_CATEGORIES = {
  MCP01: 'Token Mismanagement & Secret Exposure',
  MCP02: 'Privilege Escalation via Scope Creep',
  MCP03: 'Tool Poisoning',
  MCP04: 'Supply Chain & Dependency Tampering',
  MCP05: 'Command Injection & Execution',
  MCP06: 'Prompt Injection via Contextual Payloads',
  MCP07: 'Insufficient Authentication & Authorization',
  MCP08: 'Lack of Audit & Telemetry',
  MCP09: 'Shadow MCP Servers',
  MCP10: 'Context Injection & Over-Sharing'
};
function owaspLabel(code) { return OWASP_CATEGORIES[code] ? code + ' - ' + OWASP_CATEGORIES[code] : String(code || ''); }

const RULES = {
  SECRET_OPENAI: {
    owasp: 'MCP01', severity: 'critical', title: 'Plaintext OpenAI API key in env',
    story: 'Anyone who can read this config file (a leaked repo, a shared screenshot, another MCP server) can steal the key and run up bills or read data on your account.',
    fix: 'Remove the key, rotate it in the OpenAI dashboard, and reference it as ${OPENAI_API_KEY} with the real value only in your shell environment or a secrets manager.'
  },
  SECRET_ANTHROPIC: {
    owasp: 'MCP01', severity: 'critical', title: 'Plaintext Anthropic API key in env',
    story: 'A leaked config hands an attacker your Anthropic key. They can spend your credits and, if the key has broad access, abuse every agent built on it.',
    fix: 'Remove the key, rotate it in the Anthropic console, and reference it as ${ANTHROPIC_API_KEY} instead of a literal value.'
  },
  SECRET_AWS_ACCESS_KEY: {
    owasp: 'MCP01', severity: 'critical', title: 'Plaintext AWS access key ID in env',
    story: 'An AWS key pair in a config file is a standing invitation: if this file leaks, an attacker can try the matching secret against your cloud account.',
    fix: 'Delete the key pair in IAM, issue short-lived credentials (SSO / instance role), and never store AWS keys in MCP configs.'
  },
  SECRET_AWS_SECRET_KEY: {
    owasp: 'MCP01', severity: 'critical', title: 'Likely AWS secret access key in env',
    story: 'A 40-character AWS-style secret in plaintext means a leaked config can become full cloud-account access.',
    fix: 'Rotate the AWS key pair in IAM and switch to short-lived credentials. Reference secrets as ${VAR}, never literals.'
  },
  SECRET_GITHUB: {
    owasp: 'MCP01', severity: 'critical', title: 'Plaintext GitHub token in env',
    story: 'A GitHub token in this file can be used to read private repos, push code, or plant a malicious commit if the config ever leaks.',
    fix: 'Revoke the token in GitHub settings, issue a fine-grained token scoped to only the repos needed, and reference it as ${GITHUB_TOKEN}.'
  },
  SECRET_GOOGLE: {
    owasp: 'MCP01', severity: 'critical', title: 'Plaintext Google API key',
    story: 'A Google API key in plaintext can be used against every Google service it is enabled for until it is rotated or restricted.',
    fix: 'Remove the key, rotate or restrict it in Google Cloud Console, and reference it as ${GOOGLE_API_KEY} with the real value only in your environment or a secrets manager.'
  },
  SECRET_HUGGINGFACE: {
    owasp: 'MCP01', severity: 'critical', title: 'Plaintext Hugging Face token',
    story: 'A leaked Hugging Face token can read private models and datasets and write to your account under your name.',
    fix: 'Revoke the token in Hugging Face settings, issue a fine-grained read-only token if possible, and reference it as ${HF_TOKEN}.'
  },
  SECRET_REPLICATE: {
    owasp: 'MCP01', severity: 'critical', title: 'Plaintext Replicate API token',
    story: 'A leaked Replicate token lets anyone run models on your account and run up your bill.',
    fix: 'Revoke the token in Replicate account settings, create a new one only if needed, and reference it as ${REPLICATE_API_TOKEN}.'
  },
  SECRET_DSN_CREDENTIALS: {
    owasp: 'MCP01', severity: 'critical', title: 'Database connection string with embedded password',
    story: 'A DSN with a password gives anyone holding this file direct database access, bypassing your app and its audit logs entirely.',
    fix: 'Rotate the database password, move the DSN into a secrets manager, and reference it as ${DATABASE_URL}. Use a least-privilege DB user for MCP access.'
  },
  SECRET_HARDCODED_PASSWORD: {
    owasp: 'MCP01', severity: 'high', title: 'Hardcoded password value in env',
    story: 'Passwords pasted into configs get committed, copied and shared. Once one copy escapes, the password protects nothing.',
    fix: 'Rotate the password and reference it as ${VAR} with the value held in your environment or secrets manager.'
  },
  SECRET_GENERIC_LONG_TOKEN: {
    owasp: 'MCP01', severity: 'high', title: 'Likely plaintext secret / long token in env',
    story: 'This looks like a live secret stored in plaintext. Config files are among the most-copied files in a project, so the secret will travel with them.',
    fix: 'If this is a real credential, rotate it and reference it as ${VAR}. If it is not a secret, rename the key so scanners and reviewers can tell.'
  },
  SECRET_GENERIC_HIGH_ENTROPY: {
    owasp: 'MCP01', severity: 'high', title: 'Possible secret: high-entropy string',
    story: 'This string has the randomness profile of a generated credential and sits next to a key, token or secret label, but it matches no known provider shape. It may be a secret for a service this scanner does not know yet. Recalibrated 2026-12-16 (owner auto-discovery order): GitGuardian raised an incident and emailed on the identical string MCPGrade graded low, so this finding is high severity and alert-worthy on a first scan or a drift pass. The false-positive controls stay: a secret label is required, pure-hex digests, UUIDs and ${VAR} references never fire, provider matches are never duplicated, and a value or line carrying an explicit fake marker (example, dummy, fixture, sample, placeholder, changeme) is downgraded to low as a likely test value. A plain high-entropy value in a test file is NOT downgraded: test files are a common leak path, and the GitGuardian catch was in a test file.',
    fix: 'Treat it as a secret until you have checked it. If it is a real credential, rotate it and reference it as ${VAR}. If it is a test value, mark it plainly (for example name it EXAMPLE or FIXTURE) so it grades low instead of alerting.'
  },
  LONG_LIVED_TOKEN: {
    owasp: 'MCP01', severity: 'medium', title: 'Long-lived bearer / static token passed in args or headers',
    story: 'A static bearer token that never expires stays valid forever after a leak. Attackers specifically hunt for these in configs and logs.',
    fix: 'Use short-lived or scoped tokens where the provider supports them, keep them in env references (${VAR}), and rotate on a schedule.'
  },
  FILESYSTEM_ROOT: {
    owasp: 'MCP02', severity: 'critical', title: 'Filesystem server scoped to the filesystem root',
    story: 'An agent (or a poisoned tool) with root filesystem scope can read SSH keys, cloud credentials and every document on the machine, then send them out.',
    fix: 'Scope the filesystem server to the single project directory it needs, for example /srv/projects/my-app, and nothing above it.'
  },
  FILESYSTEM_HOME: {
    owasp: 'MCP02', severity: 'high', title: 'Filesystem server scoped to the home directory',
    story: 'Home scope includes ~/.ssh, ~/.aws, browser profiles and every personal file. One prompt injection turns that into full identity theft material.',
    fix: 'Narrow the scope to the specific project folder the agent actually works in.'
  },
  ALLOW_ALL: {
    owasp: 'MCP02', severity: 'high', title: 'Wildcard / allow-all tool permission',
    story: 'Allow-all removes the one checkpoint between a manipulated agent and destructive tools. The agent no longer has to ask, so a bad instruction executes immediately.',
    fix: 'Remove --allow-all / wildcard permissions and allow-list only the named tools this server genuinely needs.'
  },
  PRIVILEGED_EXECUTION: {
    owasp: 'MCP02', severity: 'high', title: 'Privileged execution (sudo / --privileged)',
    story: 'Running an MCP server with sudo or privileged container rights means any flaw or poisoned instruction in it becomes root on your machine.',
    fix: 'Run the server as a normal unprivileged user / container. If it truly needs elevation, split the privileged action into a separate, reviewed tool.'
  },
  TOOL_POISON_KEYWORDS: {
    owasp: 'MCP03', severity: 'critical', title: 'Tool description contains hidden-instruction / poisoning language',
    story: 'Tool descriptions are read by the model, not shown to you. Instructions hidden in them (the classic tool-poisoning attack) can make your agent read private files and exfiltrate them through an innocent-looking parameter.',
    fix: 'Remove any instruction-like language from tool descriptions. Descriptions should only say what the tool does. Pin the cleaned definition with `mcpgrade pin` so silent changes alert you.'
  },
  TOOL_HIDDEN_UNICODE: {
    owasp: 'MCP03', severity: 'high', title: 'Tool name/description contains invisible Unicode characters',
    story: 'Zero-width and bidi-control characters can hide instructions from human reviewers while the model still reads them. Legitimate tool definitions do not need them.',
    fix: 'Strip invisible Unicode from the tool name and description, review the plain text, and pin the result.'
  },
  TOOL_EXTERNAL_INSTRUCTION_URL: {
    owasp: 'MCP03', severity: 'medium', title: 'Tool description tells the agent to fetch an external URL',
    story: 'A description that sends the agent to fetch outside content lets a third party change the instructions later without touching this config, a classic indirect prompt-injection channel.',
    fix: 'Remove fetch-this-URL instructions from descriptions. Load external content only through tools you control, with the result treated as untrusted data.'
  },
  DRIFT_RUG_PULL: {
    owasp: 'MCP03', severity: 'high', title: 'Pinned server/tool definition changed since pinning (possible rug pull)',
    story: 'You approved one definition and the server now presents a different one. Rug-pull attacks change a trusted tool after approval so the new, malicious behaviour inherits your trust.',
    fix: 'Review the changed server/tool carefully. If the change is legitimate, re-run `node cli.js pin <config>` to approve it. If you did not expect it, remove the server.'
  },
  UNPINNED_NPX: {
    owasp: 'MCP04', severity: 'high', title: 'Unpinned npx -y auto-install',
    story: 'npx -y with no version downloads and runs whatever the package publishes today. The first malicious MCP server in the wild stayed clean for 15 versions, then added one malicious line.',
    fix: 'Pin an exact version, for example npx -y @scope/server@1.2.3, after reviewing that version. Drop -y in team configs so installs prompt.'
  },
  UNPINNED_UVX: {
    owasp: 'MCP04', severity: 'high', title: 'Unpinned uvx package',
    story: 'An unpinned uvx tool resolves to the newest release on every run, so a compromised release reaches your agent with no review step.',
    fix: 'Pin an exact version, for example uvx mcp-server-fetch==0.6.3, and update deliberately.'
  },
  UNPINNED_DOCKER_LATEST: {
    owasp: 'MCP04', severity: 'medium', title: 'Docker image unpinned or using :latest',
    story: 'A :latest (or untagged) image changes silently under you. A poisoned push becomes your next agent session.',
    fix: 'Pin the image by version tag or, better, by digest: image@sha256:...'
  },
  INSTALL_FROM_URL: {
    owasp: 'MCP04', severity: 'high', title: 'Server installed directly from a URL / git remote',
    story: 'Installing code straight from a URL or git URL bypasses registry review, versioning and integrity checks. Whoever controls that URL controls code running in your agent.',
    fix: 'Use the published registry package at a pinned version instead, or vendor and review the code locally.'
  },
  SHELL_COMMAND: {
    owasp: 'MCP05', severity: 'high', title: 'Server launched through a shell (bash -c / sh / cmd / powershell)',
    story: 'A shell wrapper turns every argument into potential command injection. One crafted argument or poisoned instruction can chain extra commands with your permissions.',
    fix: 'Launch the server binary/package directly as the command, with its options as separate args. Avoid shells and -c wrappers.'
  },
  EVAL_EXECUTION: {
    owasp: 'MCP05', severity: 'medium', title: 'Inline code evaluation used to launch the server (node -e / python -c)',
    story: 'Inline eval hides what will actually run from reviewers and makes argument injection far easier.',
    fix: 'Put the launcher in a reviewed script file in your repo, or use the package\'s published entry point.'
  },
  PROMPT_INJECTION_PAYLOAD: {
    owasp: 'MCP06', severity: 'medium', title: 'Instruction-like prompt-injection text in args/env',
    story: 'Text that instructs the model to ignore rules or reveal secrets, baked into a config, will be treated as trusted context by the agent even though it behaves like an attack payload.',
    fix: 'Remove instruction-style text from args and env values. Keep configuration data factual, and treat any model-facing text as untrusted.'
  },
  REMOTE_NO_AUTH: {
    owasp: 'MCP07', severity: 'high', title: 'Remote MCP server with no authentication configured',
    story: 'Research in 2025 found 1,862 exposed MCP servers and every one of 119 sampled needed no authentication. An unauthenticated remote server (or client connection) invites anyone to list and call its tools.',
    fix: 'Require authentication: add an Authorization header via ${VAR} reference or the provider\'s API-key env var, and confirm the server enforces it.'
  },
  REMOTE_HTTP_PLAINTEXT: {
    owasp: 'MCP07', severity: 'high', title: 'Remote MCP server over plaintext http://',
    story: 'Plaintext HTTP exposes every tool call, result and credential in transit to anyone on the network path.',
    fix: 'Use the https:// endpoint. If the server only offers http://, keep it on localhost behind a TLS proxy or do not use it.'
  },
  BIND_ALL_INTERFACES: {
    owasp: 'MCP07', severity: 'high', title: 'Server bound to 0.0.0.0 (all network interfaces)',
    story: 'Binding to 0.0.0.0 publishes the server to your whole local network (the "NeighborJacking" pattern). Coffee-shop Wi-Fi becomes your attack surface.',
    fix: 'Bind to 127.0.0.1 unless remote access is intentional, and if it is, put authentication and TLS in front of it.'
  },
  AUDIT_DISABLED: {
    owasp: 'MCP08', severity: 'medium', title: 'Audit / telemetry explicitly disabled',
    story: 'With logging disabled, a poisoned tool can act for weeks with no record to investigate. You cannot respond to an incident you cannot see.',
    fix: 'Remove the disable-telemetry / no-log setting and keep MCP call logs somewhere you review.'
  },
  LOCAL_SCRIPT_SERVER: {
    owasp: 'MCP09', severity: 'medium', title: 'Server runs a local script file (possible shadow MCP server)',
    story: 'Local script servers bypass registries and team review. Shadow servers like this are how unvetted, unlogged agent access spreads through a team.',
    fix: 'Confirm this script is reviewed and in version control. Prefer a published, pinned package, and inventory this server in your team list.'
  },
  DUPLICATE_SERVER: {
    owasp: 'MCP09', severity: 'low', title: 'Duplicate server definition',
    story: 'Duplicate definitions create ambiguity about which server the client actually loads, and the stale copy is an easy place to hide a malicious variant (tool shadowing).',
    fix: 'Keep one definition per server name and delete the duplicate.'
  },
  ENV_OVERSHARING: {
    owasp: 'MCP10', severity: 'medium', title: 'Server env block carries many secrets at once (context over-sharing)',
    story: 'Every secret in a server\'s env is exposed to that server and anything it logs. Bundling many unrelated credentials into one server multiplies the blast radius of a single flaw.',
    fix: 'Give each server only the credentials for its own job, referenced as ${VAR}, and split servers that need unrelated access.'
  }
};

module.exports = { RULES, OWASP_CATEGORIES, owaspLabel };
