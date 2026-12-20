'use strict';
/**
 * Epic 7 (2026-12-17): git-history secret scanning.
 *
 * Gap recorded head-to-head against TruffleHog on 2026-12-14: TruffleHog's
 * git mode found a secret in a commit whose file was later deleted, while
 * MCPGrade scanned the (clean) working tree only and found nothing. A secret
 * removed from the tree is still live in history and still needs rotation.
 *
 * This module scans ADDED lines from commit patches with the same
 * secrets-scan.js scanText engine, so evidence is provider + truncated
 * sha256 + last 4 only; no raw secret is returned, stored or logged.
 * Findings are tagged history:true with the commit they were found in, and
 * deduped across commits and against working-tree findings by the caller:
 * one distinct secret per file is reported once.
 *
 * Local route: scanLocalGitHistory(root) shells to the git binary on a
 * local checkout (bounded: commit cap, patch byte cap, per-command
 * timeout). Any failure (not a git repo, git missing) degrades to
 * { scanned:false } and never throws: a non-git directory scans as before.
 * API route: scanHistoryCommits(commits) consumes [{sha, files:[{filename,
 * patch}]}] as returned by the GitHub commit APIs, shared by the public
 * GitHub scan and the connected-repo scan.
 */
const { execFileSync } = require('child_process');
const { scanText } = require('./secrets-scan');

const MAX_HISTORY_COMMITS = 100;
const MAX_PATCH_BYTES = 4 * 1024 * 1024;

function baseEvidence(e) { return String(e || '').replace(/ \(in git history, commit [0-9a-f]+\)$/, ''); }
function findingKey(f) { return [f.file, f.rule, baseEvidence(f.evidence)].join('|'); }

/**
 * Scan one file's unified patch for added lines, tracking new-file line
 * numbers from the hunk headers so a finding points at the line the secret
 * occupied in that commit's version of the file.
 */
function findingsFromPatch(file, patch, commit) {
  const out = [];
  if (!patch || typeof patch !== 'string') return out;
  let newLine = 0;
  for (const rawLine of patch.split(/\r?\n/)) {
    const hunk = rawLine.match(/^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@/);
    if (hunk) { newLine = parseInt(hunk[1], 10); continue; }
    if (rawLine.startsWith('+++') || rawLine.startsWith('---')) continue;
    if (rawLine.startsWith('+')) {
      const text = rawLine.slice(1);
      for (const f of scanText(file, text)) {
        out.push({ ...f, line: newLine, history: true, commit: String(commit || '').slice(0, 12),
          evidence: f.evidence + ' (in git history, commit ' + String(commit || '').slice(0, 7) + ')' });
      }
      newLine++;
    } else if (!rawLine.startsWith('-') && !rawLine.startsWith('\\')) {
      newLine++;
    }
  }
  return out;
}

/** commits: [{sha, files: [{filename, patch}]}], newest first. */
function scanHistoryCommits(commits, opts = {}) {
  const cap = opts.maxCommits || MAX_HISTORY_COMMITS;
  const list = Array.isArray(commits) ? commits.slice(0, cap) : [];
  const seen = new Set();
  const findings = [];
  for (const c of list) {
    for (const file of (c && c.files) || []) {
      for (const f of findingsFromPatch(file.filename, file.patch, c.sha)) {
        const k = findingKey(f);
        if (seen.has(k)) continue;
        seen.add(k);
        findings.push(f);
      }
    }
  }
  return { scanned: true, commits: list.length, findings };
}

/** Split `git show` output (patch only, no message) into per-file patches. */
function commitsFromShowPatch(sha, patchText) {
  const files = [];
  const parts = String(patchText || '').split(/^diff --git /m);
  for (const part of parts) {
    if (!part.trim()) continue;
    const head = part.match(/^a\/.+ b\/(.+)/);
    if (!head) continue;
    files.push({ filename: head[1].trim(), patch: part });
  }
  return { sha, files };
}

function scanLocalGitHistory(root, opts = {}) {
  const cap = opts.maxCommits || MAX_HISTORY_COMMITS;
  const git = (args) => execFileSync('git', ['-C', root, ...args],
    { encoding: 'utf8', timeout: 20000, maxBuffer: MAX_PATCH_BYTES + 1024 * 1024, stdio: ['ignore', 'pipe', 'ignore'] });
  let shas;
  try {
    const out = git(['log', '--all', '--format=%H', '-n', String(cap)]);
    shas = out.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
  } catch { return { scanned: false, commits: 0, findings: [] }; }
  if (!shas.length) return { scanned: true, commits: 0, findings: [] };
  const commits = [];
  for (const sha of shas) {
    let patch = '';
    try { patch = git(['show', '--format=', '--unified=0', '--no-renames', sha]); } catch { continue; }
    if (patch.length > MAX_PATCH_BYTES) patch = patch.slice(0, MAX_PATCH_BYTES);
    commits.push(commitsFromShowPatch(sha, patch));
  }
  return scanHistoryCommits(commits, opts);
}

/** Merge history findings into a working-tree finding list, dropping any
 * whose file+rule+evidence already appears in the working tree. */
function mergeHistoryFindings(workingFindings, historyFindings) {
  const seen = new Set((workingFindings || []).map(findingKey));
  const added = [];
  for (const f of historyFindings || []) {
    // findingKey compares on base evidence (provider + hash + last 4),
    // so a secret still present in the working tree is never duplicated.
    const k = findingKey(f);
    if (seen.has(k)) continue;
    seen.add(k);
    added.push(f);
  }
  return added;
}

module.exports = { findingsFromPatch, scanHistoryCommits, scanLocalGitHistory, mergeHistoryFindings, MAX_HISTORY_COMMITS };
