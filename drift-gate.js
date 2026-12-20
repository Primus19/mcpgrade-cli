'use strict';
// P1-29 drift gate mode (queue item 2, CI fail-on-change parity with
// Nulladrift's check): compare a config against a committed
// .mcpgrade-pins.json and fail when a pinned server definition moved,
// a pinned server disappeared, or a server appears that was never
// pinned. Pins are hashes only; this module never sees or emits a raw
// secret value (env values enter fingerprints as hash + last 4 inside
// engine.js, exactly as in scan()).
const path = require('path');
const { extractServers, fingerprintServer, fingerprintFields, assertMcpConfig } = require('./engine');

// A CI checkout lives at a different absolute path than the machine
// that pinned, so a pins entry is matched by, in order: the exact
// resolved path, a key with the same file basename, or the file's
// only entry. Returns { key, pins } or null.
function selectPinsEntry(pinsData, configFile) {
  if (!pinsData || typeof pinsData !== 'object') return null;
  const keys = Object.keys(pinsData).filter(k => k !== '_mcpgrade' && pinsData[k] && typeof pinsData[k] === 'object');
  if (!keys.length) return null;
  const resolved = path.resolve(configFile);
  let key = keys.find(k => path.resolve(k) === resolved);
  if (!key) {
    const base = path.basename(configFile);
    const byBase = keys.filter(k => path.basename(k) === base);
    if (byBase.length === 1) key = byBase[0];
  }
  if (!key && keys.length === 1) key = keys[0];
  if (!key) return null;
  const pins = {};
  for (const [name, v] of Object.entries(pinsData[key])) if (typeof v === 'string' && v) pins[name] = v;
  return Object.keys(pins).length ? { key, pins } : null;
}

function richPinsFor(pinsData) {
  const rich = (pinsData && pinsData._mcpgrade && pinsData._mcpgrade.pins) || {};
  const out = {};
  for (const [name, p] of Object.entries(rich)) {
    if (p && typeof p.fingerprint === 'string') out[name] = p;
  }
  return out;
}

// Returns { ok, checked, drift: [{ server, kind, fields }] } where kind
// is 'changed' | 'removed' | 'unpinned'. For a changed server, fields
// names the canonical pieces whose hashes moved, when the pins file
// carries the rich _mcpgrade block (files pinned by `cli.js pin` do);
// with a plain hash-only pins file, fields is empty and the change is
// reported at server level.
function checkDrift(config, pinsData, configFile) {
  assertMcpConfig(config);
  const selected = selectPinsEntry(pinsData, configFile);
  if (!selected) return null;
  const rich = richPinsFor(pinsData);
  const current = {};
  for (const s of extractServers(config)) current[s.name] = { fingerprint: fingerprintServer(s), fields: fingerprintFields(s) };
  const drift = [];
  for (const [name, pinnedHash] of Object.entries(selected.pins)) {
    const cur = current[name];
    if (!cur) { drift.push({ server: name, kind: 'removed', fields: [] }); continue; }
    if (cur.fingerprint !== pinnedHash) {
      let fields = [];
      const rp = rich[name];
      if (rp && rp.fields && typeof rp.fields === 'object') {
        fields = Object.keys(cur.fields).filter(f => rp.fields[f] && rp.fields[f] !== cur.fields[f]);
      }
      drift.push({ server: name, kind: 'changed', fields, pinned: pinnedHash.slice(0, 12), current: cur.fingerprint.slice(0, 12) });
    }
  }
  for (const name of Object.keys(current)) {
    if (!(name in selected.pins)) drift.push({ server: name, kind: 'unpinned', fields: [] });
  }
  return { ok: drift.length === 0, checked: Object.keys(selected.pins).length, pinsKey: selected.key, drift };
}

module.exports = { checkDrift, selectPinsEntry, richPinsFor };
