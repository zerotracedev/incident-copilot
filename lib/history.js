/**
 * History Detective: clones the repository in memory (pure JS, no git binary, no token)
 * and scans every unique file version in recent history. Finds secrets that were
 * "deleted" from the code but are still public in git history, and when each
 * secret first became public (its exposure window).
 */
import git from 'isomorphic-git';
import http from 'isomorphic-git/http/node';
import { Volume, createFsFromVolume } from 'memfs';
import { scanText, redactText } from './scanner.js';

const MAX_BLOB = 300 * 1024;
const SKIP = /(^|\/)(node_modules|vendor|dist|build)\/|\.(png|jpe?g|gif|ico|pdf|zip|gz|jar|woff2?|ttf|mp[34]|lock|min\.js|map)$/i;

export async function scanHistory({ owner, repo, depth = 150, deadlineMs = 25000 }) {
  const fs = createFsFromVolume(new Volume());
  const dir = '/repo';
  const started = Date.now();
  await git.clone({ fs, http, dir, url: `https://github.com/${owner}/${repo}.git`, singleBranch: true, depth, noCheckout: true });
  const commits = await git.log({ fs, dir, depth });
  // oldest first, so the first time we see a secret is when it was introduced
  commits.reverse();

  const scannedBlobs = new Set();
  const secrets = new Map(); // key -> {finding, firstCommit, lastCommit, paths:Set}
  let blobsScanned = 0;
  let truncated = false;

  for (let ci = 0; ci < commits.length; ci++) {
    if (Date.now() - started > deadlineMs) { truncated = true; break; }
    const c = commits[ci];
    const parent = ci > 0 ? commits[ci - 1].oid : null;
    const trees = parent ? [git.TREE({ ref: parent }), git.TREE({ ref: c.oid })] : [git.TREE({ ref: c.oid })];
    const changed = [];
    await git.walk({
      fs, dir, trees,
      map: async (filepath, entries) => {
        const [a, b] = parent ? entries : [null, entries[0]];
        if (filepath !== '.' && SKIP.test(filepath + (b && (await b.type()) === 'tree' ? '/' : ''))) return null;
        if (!b) return null;
        const bOid = await b.oid();
        if (a && (await a.oid()) === bOid) return null; // unchanged subtree or file: prune
        if ((await b.type()) === 'blob') changed.push({ path: filepath, oid: bOid });
        return true;
      }
    });
    for (const { path, oid } of changed) {
      if (scannedBlobs.has(oid)) continue;
      scannedBlobs.add(oid);
      const { blob } = await git.readBlob({ fs, dir, oid });
      if (blob.length > MAX_BLOB || blob.subarray(0, 2000).includes(0)) continue;
      blobsScanned++;
      const text = Buffer.from(blob).toString('utf8');
      const lines = text.split(/\r?\n/);
      for (const f of scanText(text, { source: path, includeSecret: true })) {
        f.context = redactText(lines[f.line - 1] || '').text.trim().slice(0, 240);
        const key = `${f.ruleId}:${f.secret}`;
        const meta = { oid: c.oid, date: new Date(c.commit.author.timestamp * 1000).toISOString(), author: c.commit.author.name, message: c.commit.message.split('\n')[0] };
        if (!secrets.has(key)) secrets.set(key, { finding: f, firstCommit: meta, paths: new Set([path]) });
        else secrets.get(key).paths.add(path);
      }
    }
  }
  return {
    commits: commits.length, blobsScanned, truncated, ms: Date.now() - started,
    headOid: commits[commits.length - 1]?.oid,
    secrets: [...secrets.values()].map((s) => ({ ...s, paths: [...s.paths] }))
  };
}
