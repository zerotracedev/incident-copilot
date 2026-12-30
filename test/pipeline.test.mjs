import { test } from 'node:test';
import assert from 'node:assert/strict';
import { gzipSync } from 'node:zlib';
import { parseRepoUrl, readTar } from '../lib/repo.js';
import { huntSecrets, triage, remediate, riskScore, runIncident, mergeHistory, scrubSecrets } from '../lib/agents.js';
import { buildPatch, verifyPatch, rewriteLine } from '../lib/fixer.js';
import { makeTools } from '../lib/investigator.js';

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
  const hist = { commits: 3, blobsScanned: 4, secrets: [{ finding: { ruleId: 'generic-password', name: 'Hard-coded password', severity: 'HIGH', source: 'old/settings.py', line: 1, masked: 'Old-****', secret: 'Old-Leaked-Pass-77', context: 'password = "Old-****"' }, firstCommit: { oid: 'abcdef1234', date: '2026-01-01T00:00:00Z', author: 'dev', message: 'add settings' }, paths: ['old/settings.py'] }] };
  await runIncident('demo/abc', (e) => events.push(e), { fetchFn, llmCall: async () => { throw new Error('offline'); }, investigateFn: async () => { throw new Error('offline'); }, historyFn: async () => hist, resolveFn: async () => 'HEAD' });
  const types = events.map((e) => e.type);
  for (const t of ['evidence', 'triage', 'plan', 'patch', 'report', 'done']) assert.ok(types.includes(t), t);
  const tri = events.find((e) => e.type === 'triage');
  assert.ok(tri.secrets.some((f) => f.verdict === 'real'));
  assert.ok(tri.secrets.some((f) => f.verdict === 'likely_test'));
  const json = JSON.stringify(events);
  assert.ok(!json.includes('S3cr3tPassw0rd') && !json.includes(AWS) && !json.includes('Old-Leaked-Pass-77'), 'raw secrets must never be emitted');
  assert.ok(tri.secrets.some((f) => f.inHead === false && f.history.commit === 'abcdef1'), 'history-only secret reported');
  const patch = events.find((e) => e.type === 'patch');
  assert.equal(patch.verification.stillLeaking, 0);
  assert.ok(patch.fixedSecrets.length >= 1);
});

test('fixer rewrites secrets to env lookups and verification proves it', async () => {
  assert.equal(rewriteLine('const k = "abc123secret";', 'abc123secret', 'a.js', 'API_KEY'), 'const k = process.env.API_KEY;');
  assert.equal(rewriteLine("pw = 'x-abc123secret'", 'abc123secret', 'a.py', 'PW'), 'pw = os.environ["PW"]');
  assert.equal(rewriteLine('PASSWORD: abc123secret', 'abc123secret', 'c.yml', 'PASSWORD'), 'PASSWORD: ${PASSWORD}');
  const files = [{ path: 'src/db.js', text: FILES['demo-abc/config/prod.js'] }, { path: 'package.json', text: '{\n  "dependencies": {\n    "lodash": "^4.17.15"\n  }\n}' }];
  const vault = new Map();
  const s = huntSecrets(files, vault).map((f) => ({ ...f, verdict: 'real' }));
  const p = buildPatch(files, s, vault, [{ package: 'lodash', version: '4.17.15', fixedIn: '4.17.21', manifest: 'package.json' }, { package: 'lodash', version: '4.17.15', fixedIn: '4.17.19', manifest: 'package.json' }]);
  assert.match(p.diff, /\+const db = process\.env\.DATABASE_URL;/);
  assert.match(p.diff, /process\.env\.AWS_ACCESS_KEY_ID/);
  assert.ok(!p.diff.includes("S3cr3tPassw0rd") && !p.diff.includes(AWS), "diff is redacted");
  assert.match(p.diff, /"lodash": "\^4\.17\.21"/);
  assert.match(p.diff, /\+\+\+ b\/\.env\.example/);
  const v = await verifyPatch(p, vault, [], async () => new Response(JSON.stringify({ results: [{}] })));
  assert.equal(v.stillLeaking, 0);
  assert.equal(v.vulnsAfter, 0);
});

test('investigator tools never return raw secrets', () => {
  const files = [{ path: 'config/prod.js', text: FILES['demo-abc/config/prod.js'] }];
  const t = makeTools({ files, findings: [] });
  const r = JSON.stringify([t.read_file({ path: 'config/prod.js' }), t.search_code({ text: 'postgres' }), t.search_code({ text: 'AKIA' })]);
  assert.ok(!r.includes('S3cr3tPassw0rd') && !r.includes(AWS));
  assert.ok(t.read_file({ path: 'nope' }).error);
});

test('mergeHistory links HEAD secrets to the commit that introduced them', () => {
  const vault = new Map();
  const s = huntSecrets([{ path: 'a.js', text: FILES['demo-abc/config/prod.js'] }], vault);
  const raw = vault.get(s[0].id);
  const merged = mergeHistory(s, { secrets: [{ finding: { ...s[0], secret: raw }, firstCommit: { oid: '1234567890', date: '2026-01-01T00:00:00Z', author: 'a', message: 'm' }, paths: ['a.js'] }] }, vault, Date.parse('2026-01-11T00:00:00Z'));
  assert.equal(merged.length, s.length);
  assert.equal(merged[0].history.daysExposed, 10);
});

test('raw secrets quoted by a model are masked before they are emitted', async () => {
  const tgz = gzipSync(tar(FILES));
  const fetchFn = async (url) => url.includes('codeload') ? new Response(tgz) : new Response('{}', { status: 503 });
  const events = [];
  const investigateFn = async ({ findings }) => ({ steps: 1, model: 'mock', items: findings.map((f) => ({ id: f.id, verdict: 'real', severity: 'HIGH', confidence: 1, reason: `The value ${AWS} and S3cr3tPassw0rd are production credentials.` })) });
  const llmCall = async () => ({ data: { headline: `Leak of ${AWS}`, executiveSummary: 'S3cr3tPassw0rd leaked', markdown: `key ${AWS}`, actions: [] }, meta: { model: 'mock', ms: 1 } });
  await runIncident('demo/abc', (e) => events.push(e), { fetchFn, llmCall, investigateFn, historyFn: async () => ({ commits: 0, blobsScanned: 0, secrets: [] }), resolveFn: async () => 'HEAD' });
  const json = JSON.stringify(events);
  assert.ok(!json.includes(AWS) && !json.includes('S3cr3tPassw0rd'), 'model text must not carry raw secrets');
  assert.ok(json.includes('AKIA****'), 'the masked form is shown instead');
  assert.deepEqual(scrubSecrets({ a: 'x "q\\"' }, new Map([['S1', 'nothing-here']])), { a: 'x "q\\"' });
});
