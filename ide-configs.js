'use strict';
/**
 * R-13 / queue 10 (feature 14b): IDE and browser AI assistant configs as a
 * named file class, discovered from connected repos (never pasted).
 * Clients: Cursor, VS Code, Claude Code, Cline, Continue, Windsurf.
 * Evidence: GitGuardian counted 31,088 distinct secrets in Claude Code
 * settings.local.json files on GitHub (5,343 valid) - RESEARCH_NOTES
 * 2026-12-12. settings.local.json is by definition local-only: finding
 * it committed is itself a finding. Secrets inside any IDE config are
 * already found by Module 3; this module names the file class, grades
 * it, and gives it a fingerprint so a change is drift.
 * Evidence is provider + truncated hash + last 4 only (via scanText).
 */
const crypto = require('crypto');
const { scanText } = require('./secrets-scan');
function sha256(s){return crypto.createHash('sha256').update(String(s)).digest('hex');}
const WEIGHTS={critical:20,high:10,medium:5,low:2};
function gradeFor(score){if(score>=90)return'A';if(score>=75)return'B';if(score>=60)return'C';if(score>=40)return'D';return'F';}
const PATTERNS=[
 {client:'Claude Code',re:/(^|\/)settings\.local\.json$/i,localOnly:true},
 {client:'Claude Code',re:/(^|\/)\.claude\/settings(\.local)?\.json$/i},
 {client:'Claude Code',re:/(^|\/)settings\.local\.json$/i,localOnly:true},
 {client:'Cursor',re:/(^|\/)\.cursor\//i},
 {client:'Cursor',re:/(^|\/)\.cursorrules$/i},
 {client:'VS Code',re:/(^|\/)\.vscode\/(mcp|settings|launch)\.json$/i},
 {client:'Cline',re:/cline_mcp_settings\.json$/i},
 {client:'Cline',re:/(^|\/)\.cline/i},
 {client:'Cline',re:/(^|\/)\.clinerules/i},
 {client:'Continue',re:/(^|\/)\.continue\//i},
 {client:'Continue',re:/(^|\/)\.continuerc\.json$/i},
 {client:'Windsurf',re:/(^|\/)\.windsurf\//i},
 {client:'Windsurf',re:/windsurf.*mcp.*\.json$/i},
];
function classifyIdeConfig(p){
  const path=String(p||'').replace(/\\/g,'/');
  for(const pat of PATTERNS){ if(pat.re.test(path)) return {client:pat.client, localOnly:!!pat.localOnly, path}; }
  return null;
}
function analyseIdeConfigs(files){
  const list=(Array.isArray(files)?files:[]).filter(f=>f&&classifyIdeConfig(f.name||f.path));
  const configs=[]; const findings=[]; const seen=new Set();
  const add=(rule,severity,title,fix,evidence,file,client)=>{const k=rule+'|'+evidence; if(seen.has(k))return; seen.add(k); findings.push({rule,severity,title,fix,evidence,file,client});};
  for(const f of list){
    const name=String(f.name||f.path); const cls=classifyIdeConfig(name); const content=String(f.content||'');
    const secrets=scanText(name,content);
    configs.push({path:name,client:cls.client,localOnly:cls.localOnly,secretCount:secrets.length});
    if(cls.localOnly){
      add('IDE_LOCAL_SETTINGS_COMMITTED','medium','Local-only '+cls.client+' settings file committed: '+name,'Remove settings.local.json from the repository and add it to .gitignore. This file is meant to hold machine-local settings and is a documented secret-leak class (31,088 distinct secrets found in such files on GitHub). Rotate any secret it contained.','Local-only settings file present in repo at '+name,name,cls.client);
    }
    for(const s of secrets){
      add('IDE_CONFIG_CONTAINS_SECRET','critical',cls.client+' config contains a '+s.provider+' secret: '+name,'Rotate this secret now and reference its replacement as an environment variable. IDE and agent config files are a named leak class on GitHub.',s.evidence+' at '+name+':'+s.line,name,cls.client);
    }
  }
  const counts={critical:0,high:0,medium:0,low:0}; let deduct=0;
  for(const f of findings){counts[f.severity]++; deduct+=WEIGHTS[f.severity]||0;}
  const score=list.length?Math.max(0,100-deduct):null;
  const clients=[...new Set(configs.map(c=>c.client))];
  return {ok:true,surface:'ide-configs',assessed:list.length>0,configs,clients,configCount:configs.length,findings,counts,total:findings.length,grade:list.length?gradeFor(score):null,score,fingerprint:sha256(configs.map(c=>c.path+':'+c.client+':'+c.secretCount).sort().join('|')+'|'+findings.map(f=>f.rule+'|'+f.evidence).sort().join(','))};
}
module.exports={classifyIdeConfig,analyseIdeConfigs,PATTERNS};
