import { test } from 'node:test';
import assert from 'node:assert/strict';
import { gzipSync } from 'node:zlib';
import { parseRepoUrl, readTar } from '../lib/repo.js';
import { huntSecrets, triage, remediate, riskScore, runIncident } from '../lib/agents.js';

function tar(files) {
  const parts = [];
  for (const [name, text] of Object.entries(files)) {
    const data = Buffer.from(text);
    const h = Buffer.alloc(512);
    h.write(name, 0); h.write('0000644\0', 100); h.write(data.length.toString(8).padStart(11, '0') + '\0', 124);
    h.write('0', 156); h.write('ustar\0', 257);
    parts.push(h, data, Buffer.alloc((512 - (data.length % 512)) % 512));
  }
  parts.push(Buffer.alloc(1024));
  return Buffer.concat(parts);
}

const AWS = 'AKIA' + 'Q3EGRZ7NLM5TXV2P';
const FILES = {
  'demo-abc/config/prod.js': `const db = "postgres://admin:S3cr3tPassw0rd@db.internal:5432/shop";\nconst key = "${AWS}";\n`,
  'demo-abc/test/fixtures.js': `const password = "hunter2-fixture-value";\n`,
  'demo-abc/package.json': JSON.stringify({ dependencies: { lodash: '4.17.15' } })
};

test('parseRepoUrl accepts common forms', () => {
  assert.deepEqual(parseRepoUrl('https://github.com/a/b.git'), { owner: 'a', repo: 'b', ref: 'HEAD' });
  assert.deepEqual(parseRepoUrl('a/b'), { owner: 'a', repo: 'b', ref: 'HEAD' });
  assert.equal(parseRepoUrl('github.com/a/b/tree/dev').ref, 'dev');
  assert.throws(() => parseRepoUrl('not a repo'));
});

test('readTar reads files', () => {
  const out = [...readTar(tar({ 'r/x.txt': 'hello' }))];
  assert.equal(out[0].path, 'r/x.txt');
  assert.equal(out[0].data.toString(), 'hello');
});

test('secret hunter redacts the context it hands to LLMs', () => {
  const s = huntSecrets([{ path: 'config/prod.js', text: FILES['demo-abc/config/prod.js'] }]);
  assert.ok(s.length >= 2);
  for (const f of s) {
    assert.ok(!f.context.includes('S3cr3tPassw0rd'));
    assert.ok(!f.context.includes(AWS));
  }
});

test('triage clamps bad LLM output and falls back on failure', async () => {
  const s = huntSecrets([{ path: 'config/prod.js', text: FILES['demo-abc/config/prod.js'] }]);
  const bad = await triage(s, async () => ({ data: { items: [{ id: s[0].id, verdict: 'nonsense', severity: 'ULTRA', confidence: 9, reason: 'x' }] } }));
  assert.equal(bad.secrets[0].verdict, 'real');
  assert.equal(bad.secrets[0].confidence, 1);
  assert.ok(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].includes(bad.secrets[0].severity));
  const down = await triage(s, async () => { throw new Error('429'); });
  assert.equal(down.fallback, true);
  assert.ok(down.secrets.every((f) => f.triagedBy === 'rules'));
});

test('remediation drops invented finding ids', async () => {
  const s = (await triage(huntSecrets([{ path: 'a.js', text: FILES['demo-abc/config/prod.js'] }]), async () => { throw new Error('x'); })).secrets;
  const plan = await remediate(s, [], async () => ({ data: { actions: [{ findingIds: ['S999'], priority: 'P0', title: 'fake', steps: [] }, { findingIds: [s[0].id], priority: 'P0', title: 'Rotate', steps: ['do it'] }] } }));
  assert.equal(plan.actions.length, 1);
  assert.deepEqual(plan.actions[0].findingIds, [s[0].id]);
});

test('risk score caps dependency-only risk', () => {
  const vulns = Array.from({ length: 50 }, () => ({ severity: 'CRITICAL' }));
  assert.equal(riskScore([], vulns), 60);
  assert.equal(riskScore([{ verdict: 'real', severity: 'CRITICAL' }], vulns), 85);
});

test('orchestrator runs end to end with no LLM and no network', async () => {
  const tgz = gzipSync(tar(FILES));
  const fetchFn = async (url) => {
    if (url.includes('codeload')) return new Response(tgz);
    return new Response('{}', { status: 503 }); // OSV down
  };
  const events = [];
  await runIncident('demo/abc', (e) => events.push(e), { fetchFn, llmCall: async () => { throw new Error('offline'); } });
  const types = events.map((e) => e.type);
  for (const t of ['evidence', 'triage', 'plan', 'report', 'done']) assert.ok(types.includes(t), t);
  const tri = events.find((e) => e.type === 'triage');
  assert.ok(tri.secrets.some((f) => f.verdict === 'real'));
  assert.ok(tri.secrets.some((f) => f.verdict === 'likely_test'));
  const json = JSON.stringify(events);
  assert.ok(!json.includes('S3cr3tPassw0rd') && !json.includes(AWS), 'raw secrets must never be emitted');
});
