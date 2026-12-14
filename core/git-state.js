'use strict';
/**
 * Fast, offline Git repository inspection for dirty working tree badges
 * and pinned execution manifests. Never writes to the repo or contacts remotes.
 */
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');

function gitOut(cwd, args) {
  try {
    return execFileSync('git', args, {
      cwd,
      encoding: 'utf8',
      timeout: 3000,
      stdio: ['ignore', 'pipe', 'ignore'],
    }).trim();
  } catch {
    return null;
  }
}

function inspectGitState(projectDir) {
  if (!projectDir || !fs.existsSync(projectDir)) {
    return {
      isGitRepo: false,
      commitSha: null,
      shortSha: null,
      branch: null,
      dirty: false,
      dirtyFilesCount: 0,
      dirtyFiles: [],
    };
  }
  const commitSha = gitOut(projectDir, ['rev-parse', 'HEAD']);
  if (!commitSha) {
    return {
      isGitRepo: false,
      commitSha: null,
      shortSha: null,
      branch: null,
      dirty: false,
      dirtyFilesCount: 0,
      dirtyFiles: [],
    };
  }
  const branch = gitOut(projectDir, ['rev-parse', '--abbrev-ref', 'HEAD']) || 'HEAD';
  const porcelain = gitOut(projectDir, ['status', '--porcelain']);
  const dirtyLines = porcelain ? porcelain.split('\n').filter(Boolean) : [];
  const dirtyFiles = dirtyLines.slice(0, 25).map((line) => line.slice(3).trim());
  return {
    isGitRepo: true,
    commitSha,
    shortSha: commitSha.slice(0, 10),
    branch,
    dirty: dirtyLines.length > 0,
    dirtyFilesCount: dirtyLines.length,
    dirtyFiles,
  };
}

// True when `sha` is HEAD or an ancestor of it (a waiver recorded before the commit that adds it).
function isAncestorOfHead(projectDir, sha) {
  if (!projectDir || !/^[0-9a-f]{40}$/i.test(String(sha || ''))) return false;
  try {
    execFileSync('git', ['merge-base', '--is-ancestor', sha, 'HEAD'], { cwd: projectDir, timeout: 3000, stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
}

module.exports = { inspectGitState, isAncestorOfHead };
