'use strict';
/**
 * Queue 10 (feature 14c): Hugging Face model references as a tripwire,
 * discovered from connected repos (never pasted). Reference-level only,
 * by design: this module reads CODE that references models, it does not
 * inspect model binaries. Protect AI ModelScan and PickleScan inspect
 * the actual files (pickle, H5, SavedModel); MCPGrade does not, and no
 * copy anywhere claims it does. What this adds to the estate: the day a
 * watched repo gains a pickle load, an unpinned model, or a mutable
 * revision, that is a finding in the inbox and, on the next monitor
 * pass, drift against the pinned hf fingerprint.
 * Rules:
 *  HF_UNSAFE_PICKLE_LOAD (critical): pickle.load/loads, dill.load/loads
 *    or marshal.loads in code: deserialising untrusted data is code
 *    execution by design (CWE-502).
 *  HF_TORCH_LOAD_NO_WEIGHTS_ONLY (high): torch.load(...) on a line
 *    without weights_only=True (the PyTorch 2.6+ safe path).
 *  HF_MODEL_UNPINNED (medium): from_pretrained / snapshot_download /
 *    hf_hub_download of an owner/model id with no revision pin.
 *  HF_MODEL_MUTABLE_REVISION (medium): revision= main/master (a branch
 *    name moves; only a commit SHA pins).
 *  HF_SECRET_IN_HF_FILE (critical): a Module 3 secret inside a file
 *    that carries Hugging Face references (Space configs included);
 *    evidence is provider + truncated hash + last 4 only, via scanText.
 */
const crypto = require('crypto');
const { scanText } = require('./secrets-scan');
function sha256(s){return crypto.createHash('sha256').update(String(s)).digest('hex');}
const WEIGHTS={critical:20,high:10,medium:5,low:2};
function gradeFor(score){if(score>=90)return'A';if(score>=75)return'B';if(score>=60)return'C';if(score>=40)return'D';return'F';}
const CODE_EXT=/\.(py|js|ts|jsx|tsx|ipynb|yaml|yml|toml|json)$/i;
const NON_MODEL_HEADS=new Set(['docs','papers','blog','collections','datasets','spaces','join','login','settings','hub','models','tasks','inference','pricing','hardware']);
const HF_HINT=/huggingface|from_pretrained|hf_hub|snapshot_download|transformers|diffusers|sentence_transformers/i;
const PICKLE_RE=/\b(?:pickle|dill)\s*\.\s*loads?\s*\(|\bmarshal\s*\.\s*loads\s*\(/;
const TORCH_LOAD_RE=/\btorch\s*\.\s*load\s*\(/;
const MODEL_CALL_RE=/(?:from_pretrained|snapshot_download|hf_hub_download|AutoModel\w*\.from_pretrained|AutoTokenizer\.from_pretrained)\s*\(\s*['"]([A-Za-z0-9][A-Za-z0-9._-]*\/[A-Za-z0-9][A-Za-z0-9._-]*)['"]/g;
const HF_URL_RE=/huggingface\.co\/([A-Za-z0-9][A-Za-z0-9._-]*\/[A-Za-z0-9][A-Za-z0-9._-]*)/g;
const REVISION_RE=/revision\s*[:=]\s*['"]([^'"]+)['"]/;
const SHA_RE=/^[0-9a-f]{40}$/i;

function isHfCandidate(name, content){
  const p=String(name||'');
  if(!CODE_EXT.test(p)) return false;
  const c=String(content||'');
  return HF_HINT.test(c) || PICKLE_RE.test(c) || TORCH_LOAD_RE.test(c);
}
function analyseHfRefs(files){
  const list=(Array.isArray(files)?files:[]).filter(f=>f&&isHfCandidate(f.name||f.path,f.content));
  const refs=[]; const findings=[]; const seen=new Set(); const refSeen=new Set();
  const add=(rule,severity,title,fix,evidence,file)=>{const k=rule+'|'+file+'|'+evidence; if(seen.has(k))return; seen.add(k); findings.push({rule,severity,title,fix,evidence,file});};
  for(const f of list){
    const name=String(f.name||f.path); const content=String(f.content||'');
    const lines=content.split(/\r?\n/);
    lines.forEach((line,idx)=>{
      const at=name+':'+(idx+1);
      if(PICKLE_RE.test(line)){
        add('HF_UNSAFE_PICKLE_LOAD','critical','Unsafe deserialisation (pickle/dill/marshal load) in '+name,'Load models in the safetensors format, or torch.load with weights_only=True. A pickle stream is code: loading an untrusted one executes whatever it carries (CWE-502).','Pickle-family load call at '+at,name);
      }
      if(TORCH_LOAD_RE.test(line) && !/weights_only\s*=\s*True/.test(line)){
        add('HF_TORCH_LOAD_NO_WEIGHTS_ONLY','high','torch.load without weights_only=True in '+name,'Pass weights_only=True to torch.load (the default since PyTorch 2.6), or migrate the checkpoint to safetensors. Without it, torch.load unpickles arbitrary objects.','torch.load call without weights_only=True at '+at,name);
      }
    });
    const revMatch=content.match(REVISION_RE);
    const revision=revMatch?revMatch[1]:null;
    const pinned=!!(revision && SHA_RE.test(revision));
    const collect=(model)=>{
      if(NON_MODEL_HEADS.has(String(model).split('/')[0].toLowerCase())) return;
      const key=model+'|'+name; if(refSeen.has(key))return; refSeen.add(key);
      refs.push({model,file:name,pinned,revision:revision||null});
      if(!revision){
        add('HF_MODEL_UNPINNED','medium','Hugging Face model '+model+' referenced with no revision pin in '+name,'Pin revision to the full commit SHA of the model revision you reviewed. An unpinned reference silently follows whatever the model repo serves next.','Unpinned model reference '+model+' in '+name,name);
      } else if(!pinned){
        add('HF_MODEL_MUTABLE_REVISION','medium','Hugging Face model '+model+' pinned to a mutable revision ('+revision+') in '+name,'Pin revision to the full 40-character commit SHA. A branch name like main moves when the model repo changes, so the pin does not pin anything.','Model '+model+' at revision '+revision+' in '+name,name);
      }
    };
    let m; MODEL_CALL_RE.lastIndex=0;
    while((m=MODEL_CALL_RE.exec(content))!==null) collect(m[1]);
    HF_URL_RE.lastIndex=0;
    while((m=HF_URL_RE.exec(content))!==null){ if(!NON_MODEL_HEADS.has(m[1].split('/')[0].toLowerCase())) collect(m[1]); }
    for(const s of scanText(name,content)){
      add('HF_SECRET_IN_HF_FILE','critical','Secret in a file carrying Hugging Face references: '+name,'Rotate this secret now and pass its replacement through the environment or the Hub secret store. Space and model configs are committed files and are scanned publicly.',s.evidence+' at '+name+':'+s.line,name);
    }
  }
  const counts={critical:0,high:0,medium:0,low:0}; let deduct=0;
  for(const f of findings){counts[f.severity]++; deduct+=WEIGHTS[f.severity]||0;}
  const score=list.length?Math.max(0,100-deduct):null;
  const models=[...new Set(refs.map(r=>r.model))];
  return {ok:true,surface:'hf-refs',assessed:list.length>0,refs,models,refCount:refs.length,findings,counts,total:findings.length,grade:list.length?gradeFor(score):null,score,fingerprint:sha256(refs.map(r=>r.model+':'+r.file+':'+(r.pinned?'pinned':'unpinned')).sort().join('|')+'|'+findings.map(f=>f.rule+'|'+f.evidence).sort().join(','))};
}
module.exports={isHfCandidate,analyseHfRefs};
