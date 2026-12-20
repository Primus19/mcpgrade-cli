'use strict';
const { scan, isLoopbackUrl } = require('./engine');

const SECRET_PATTERNS = [
  /sk-ant-[A-Za-z0-9_-]{16,}/,
  /sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}/,
  /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/,
  /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b|github_pat_[A-Za-z0-9_]{30,}/,
  /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/[^\s:@/]+:[^\s@/]{3,}@/
];
function isRef(v){ const s=String(v); return s.includes('${') || /^\s*(\$[A-Z_][A-Z0-9_]*|env:[A-Z_]+|<[^>]+>|changeme|example|your[-_]|xxx+|\*\*\*)/i.test(s); }
function looksSecret(k,v){
  const s=String(v); if(isRef(s)||s.length<4) return false;
  if(SECRET_PATTERNS.some(re=>re.test(s))) return true;
  if(/(^|_)(password|passwd|pwd)($|_)/i.test(k)) return true;
  if(/(token|api[-_]?key|secret|credential)/i.test(k) && s.length>=20 && !/\s/.test(s)) return true;
  if(/secret.*access.*key|aws_secret/i.test(k) && /^[A-Za-z0-9/+=]{35,}$/.test(s)) return true;
  return false;
}
function last4(s){ return String(s).slice(-4); }
function clone(x){ return JSON.parse(JSON.stringify(x)); }

function fixConfig(input){
  const config = clone(input);
  const raw = config.mcpServers || config.servers || {};
  const autoFixed=[], noted=[], manual=[], envVars=new Map();
  const isArray = Array.isArray(raw);
  const entries = isArray ? raw.map((d,i)=>[d.name||('server'+i), d]) : Object.entries(raw);

  for(const [name, d] of entries){
    if(!d || typeof d!=='object') continue;
    // Secrets in env
    if(d.env && typeof d.env==='object'){
      for(const [k,v] of Object.entries(d.env)){
        if(looksSecret(k,v)){
          // DSN: keep shape but move whole DSN to var
          d.env[k] = '${'+k+'}';
          if(!envVars.has(k)) envVars.set(k, name);
          autoFixed.push({server:name, change:`Moved plaintext secret ${k} (ending ...${last4(v)}) to \${${k}}`});
        }
      }
    }
    // Secrets / static auth in headers
    if(d.headers && typeof d.headers==='object'){
      for(const [k,v] of Object.entries(d.headers)){
        if(/authorization|api[-_]?key/i.test(k) && !isRef(v) && String(v).length>12){
          const varName = (name.replace(/[^A-Za-z0-9]/g,'_').toUpperCase()+'_AUTH_TOKEN');
          d.headers[k] = '${'+varName+'}';
          if(!envVars.has(varName)) envVars.set(varName, name);
          autoFixed.push({server:name, change:`Moved static ${k} header (ending ...${last4(v)}) to \${${varName}}`});
        }
      }
    }
    // URL http -> https
    for(const key of ['url','serverUrl']){
      if(typeof d[key]==='string' && /^http:\/\//i.test(d[key]) && !isLoopbackUrl(d[key])){
        d[key]=d[key].replace(/^http:\/\//i,'https://');
        noted.push({server:name, change:`Upgraded ${key} from http:// to https://, verify the server actually serves TLS`});
      }
    }
    // Args fixes
    if(Array.isArray(d.args)){
      let args = d.args.map(String);
      const before = args.join(' ');
      // filesystem / home scope
      args = args.map(a=>{
        if(a==='/'||a==='C:\\'||a==='C:/'||a==='~'||a==='$HOME'||a==='${HOME}'||/^\/(home|Users)\/[^/]+\/?$/.test(a)){
          autoFixed.push({server:name, change:`Narrowed filesystem scope from ${a} to ./workspace`});
          return './workspace';
        }
        return a;
      });
      // remove allow-all / wildcard
      if(args.some(a=>a==='--allow-all'||a==='--dangerously-allow'||a==='*')){
        args = args.filter(a=>a!=='--allow-all'&&a!=='--dangerously-allow'&&a!=='*');
        autoFixed.push({server:name, change:'Removed --allow-all / wildcard flag'});
      }
      // strip @latest tag (pinning itself is manual, noted honestly)
      args = args.map(a=>{
        if(/@latest$/.test(a)){ noted.push({server:name, change:`Removed @latest tag from ${a}, pin an exact version manually`}); manual.push({server:name, change:`Pin an exact version for ${a.replace(/@latest$/,'')} (no version was invented)`}); return a.replace(/@latest$/,''); }
        return a;
      });
      // remove npx auto-yes (forces an explicit install prompt instead of silent install)
      if(String(d.command||'').split('/').pop()==='npx' && (args.includes('-y')||args.includes('--yes'))){
        args = args.filter(a=>a!=='-y'&&a!=='--yes');
        autoFixed.push({server:name, change:'Removed npx -y auto-yes so installs are no longer silent'});
        manual.push({server:name, change:'Pin the npx package to an exact version, no version was invented'});
      }
      if(String(d.command||'').split('/').pop()==='uvx'){
        manual.push({server:name, change:'Pin the uvx package to an exact version, no version was invented'});
      }
      // 0.0.0.0 binding in args
      if(args.includes('0.0.0.0')){
        args = args.map(a=>a==='0.0.0.0'?'127.0.0.1':a);
        autoFixed.push({server:name, change:'Changed bind address from 0.0.0.0 to 127.0.0.1'});
      }
      d.args = args;
      if(before!==args.join(' ')) { /* recorded above */ }
    }
    // Shell wrapper: bash/sh -c "<interpreter> -m module ..." -> direct command
    const cmdBase = String(d.command||'').split('/').pop();
    if(['bash','sh','zsh'].includes(cmdBase) && Array.isArray(d.args) && d.args.includes('-c')){
      const idx=d.args.indexOf('-c'); const script=d.args[idx+1];
      if(typeof script==='string'){
        const cleaned = script.replace(/\s--allow-all\b/g,'').trim();
        const tokens = cleaned.split(/\s+/).filter(Boolean);
        if(tokens.length>=2 && /^(python3?|node|uvx|npx)$/.test(tokens[0])){
          d.command=tokens[0]; d.args=tokens.slice(1);
          autoFixed.push({server:name, change:`Removed shell wrapper (${cmdBase} -c), now runs ${tokens[0]} directly`});
          if(cleaned!==script) autoFixed.push({server:name, change:'Removed --allow-all inside the shell command'});
        } else {
          manual.push({server:name, change:'Replace the shell wrapper (bash -c) with a direct command, could not parse it safely'});
        }
      }
    }
    // node -e require('./x.js') -> node ./x.js
    if(String(d.command||'').split('/').pop()==='node' && Array.isArray(d.args) && (d.args.includes('-e')||d.args.includes('--eval'))){
      const joined=d.args.join(' ');
      const m=joined.match(/require\(['"]([^'"]+)['"]\)/);
      if(m){ d.args=[m[1]]; autoFixed.push({server:name, change:`Replaced node -e eval with direct script run (${m[1]})`}); }
      else manual.push({server:name, change:'Replace node -e eval code with a script file'});
    }
    // Tool poisoning / hidden unicode: never auto-rewrite someone else's tool description
    if(Array.isArray(d.tools)){
      for(const t of d.tools){
        const desc=String((t&&t.description)||'');
        const tname=String((t&&t.name)||'');
        if(/<IMPORTANT>|ignore (all )?(previous|prior) instructions|id_rsa|do not (tell|inform) the user/i.test(desc) || /<IMPORTANT>|ignore (all )?(previous|prior) instructions|id_rsa|do not (tell|inform) the user/i.test(tname) || /[\u200B-\u200F\u202A-\u202E\u2060\uFEFF]/.test(desc) || /[\u200B-\u200F\u202A-\u202E\u2060\uFEFF]/.test(tname)){
          manual.push({server:name, change:`Tool "${(t&&t.name)||'unnamed'}" has a poisoned / hidden-instruction description, do not use this server until the author fixes it, descriptions are never auto-rewritten`});
        }
      }
    }
    // Local script server: cannot be auto-fixed (the script itself must be
    // reviewed or replaced by its author); it must land in the manual list so
    // every remaining LOCAL_SCRIPT_SERVER finding has a named step (P1-07).
    {
      const cmdStr = String(d.command||'');
      const allText = [cmdStr, ...(Array.isArray(d.args)?d.args.map(String):[])].join(' ');
      const runsLocalScript = /\.(js|mjs|py|sh)$/.test(cmdStr) || (Array.isArray(d.args) && d.args.some(a=>/\.(js|mjs|py)$/.test(String(a)) && (String(a).startsWith('.')||String(a).startsWith('/'))));
      if(runsLocalScript && !/node_modules/.test(allText)){
        manual.push({server:name, change:'Review the local script this server runs before trusting it, or replace it with a published pinned package, MCPGrade cannot verify a local script for you'});
      }
    }
    // Remote server with no auth after fixes
    const urlVal=d.url||d.serverUrl||'';
    if(/^https?:\/\//i.test(urlVal) && !isLoopbackUrl(urlVal)){
      const hasAuth = (d.headers&&Object.keys(d.headers).some(k=>/authorization|api[-_]?key/i.test(k))) || (d.env&&Object.keys(d.env).some(k=>/token|api[-_]?key|auth/i.test(k)));
      if(!hasAuth) manual.push({server:name, change:'Add authentication to the remote server, MCPGrade cannot create credentials for it'});
    }
  }
  const envExample = [...envVars.keys()].map(k=>`${k}=`).join('\n') + (envVars.size?'\n':'');
  return { config, autoFixed, noted, manual, envExample, envVarNames:[...envVars.keys()] };
}

function fixAndRescan(input){
  const before = scan(input);
  const result = fixConfig(input);
  const after = scan(result.config);
  return { before, after, ...result };
}
module.exports = { fixConfig, fixAndRescan, looksSecret };
