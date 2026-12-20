/**
 * Recon: download a public GitHub repository as a tarball and return its text files.
 * Uses codeload.github.com (no API token, no API rate limit) and a tiny tar reader,
 * so it runs on any serverless runtime with no native dependencies.
 */
import { gunzipSync } from 'node:zlib';
import git from 'isomorphic-git';
import http from 'isomorphic-git/http/node';

const MAX_TARBALL = 25 * 1024 * 1024; // 25 MB compressed
const MAX_FILE = 300 * 1024;          // skip files bigger than 300 KB
const MAX_FILES = 1500;
const SKIP_DIR = /(^|\/)(node_modules|vendor|dist|build|\.git|\.next|coverage|__pycache__|\.venv|venv)\//;
const BINARY_EXT = /\.(png|jpe?g|gif|webp|ico|svg|pdf|zip|gz|tgz|jar|war|class|exe|dll|so|dylib|bin|woff2?|ttf|eot|mp[34]|mov|avi|wav|lock|min\.js|map)$/i;

/** Accepts "owner/repo", "https://github.com/owner/repo(.git)", optionally with /tree/<ref>. */
export function parseRepoUrl(input) {
  const s = String(input || '').trim();
  const m = s.match(/^(?:https?:\/\/)?(?:www\.)?(?:github\.com\/)?([\w.-]+)\/([\w.-]+?)(?:\.git)?(?:\/tree\/([^\s?#]+))?\/?(?:[?#].*)?$/i);
  if (!m) throw new Error('Enter a public GitHub repository, e.g. https://github.com/owner/repo');
  return { owner: m[1], repo: m[2], ref: m[3] || 'HEAD' };
}

/** Minimal ustar/pax reader: yields { path, data } for regular files. */
export function* readTar(buf) {
  let off = 0;
  let longName = null;
  while (off + 512 <= buf.length) {
    const header = buf.subarray(off, off + 512);
    if (header.every((b) => b === 0)) break;
    const str = (a, b) => header.subarray(a, b).toString('utf8').replace(/\0.*$/s, '');
    let name = str(0, 100);
    const size = parseInt(str(124, 136).trim() || '0', 8);
    const type = String.fromCharCode(header[156] || 48);
    const prefix = str(345, 500);
    if (prefix) name = `${prefix}/${name}`;
    const dataStart = off + 512;
    const data = buf.subarray(dataStart, dataStart + size);
    off = dataStart + Math.ceil(size / 512) * 512;

    if (type === 'L') { longName = data.toString('utf8').replace(/\0.*$/s, ''); continue; }
    if (type === 'x') {
      const pathRec = data.toString('utf8').match(/\d+ path=([^\n]*)\n/);
      if (pathRec) longName = pathRec[1];
      continue;
    }
    if (type === 'g') continue;
    if (longName) { name = longName; longName = null; }
    if (type === '0' || type === '\0' || type === '7') yield { path: name, data };
  }
}

function looksBinary(data) {
  const n = Math.min(data.length, 4000);
  for (let i = 0; i < n; i++) if (data[i] === 0) return true;
  return false;
}

/** Resolve HEAD to a commit SHA so a cached tarball can never be stale. */
export async function resolveHead(owner, repo) {
  try {
    const refs = await git.listServerRefs({ http, url: `https://github.com/${owner}/${repo}.git`, prefix: 'HEAD', symrefs: true });
    return refs.find((r) => r.ref === 'HEAD')?.oid || 'HEAD';
  } catch { return 'HEAD'; }
}

/**
 * Download and unpack a repository.
 * @returns {Promise<{owner, repo, ref, files: Array<{path, text}>, skipped: number}>}
 */
export async function fetchRepo(input, fetchFn = fetch, { resolve = resolveHead } = {}) {
  const parsed = parseRepoUrl(input);
  const { owner, repo } = parsed;
  const ref = parsed.ref === 'HEAD' ? await resolve(owner, repo) : parsed.ref;
  const url = `https://codeload.github.com/${owner}/${repo}/tar.gz/${ref}`;
  const res = await fetchFn(url, { redirect: 'follow' });
  if (res.status === 404) throw new Error(`Repository ${owner}/${repo} not found or not public`);
  if (!res.ok) throw new Error(`GitHub download failed: HTTP ${res.status}`);
  const gz = Buffer.from(await res.arrayBuffer());
  if (gz.length > MAX_TARBALL) throw new Error('Repository is too large for the demo (over 25 MB compressed)');
  const tar = gunzipSync(gz);

  const files = [];
  let skipped = 0;
  for (const { path, data } of readTar(tar)) {
    const rel = path.split('/').slice(1).join('/'); // drop "repo-sha/" root folder
    if (!rel) continue;
    if (SKIP_DIR.test(rel) || BINARY_EXT.test(rel) || data.length > MAX_FILE || looksBinary(data)) { skipped++; continue; }
    if (files.length >= MAX_FILES) { skipped++; continue; }
    files.push({ path: rel, text: data.toString('utf8') });
  }
  return { owner, repo, ref, files, skipped };
}
