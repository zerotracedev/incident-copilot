// Benchmark: how well does each triage strategy separate real leaks from noise?
// Usage: node bench/run.mjs   (needs GEMINI_API_KEY in .env)
import fs from 'node:fs';
import { CASES } from './cases.mjs';
import { huntSecrets, triage, applyVerdicts } from '../lib/agents.js';
import { investigate } from '../lib/investigator.js';
import { callJson } from '../lib/llm.js';

for (const l of (fs.existsSync('.env') ? fs.readFileSync('.env', 'utf8') : '').split('\n')) { const m = l.match(/^([A-Z_]+)=(.*)$/); if (m && !process.env[m[1]]) process.env[m[1]] = m[2]; }

const files = CASES.map(([label, path, text], i) => ({ path: path.replace(/(\.[^./]+)?$/, (ext) => `${i ? '' : ''}${ext}`), text, label, i }));
// make every path unique so findings map back to their case
files.forEach((f, i) => { if (files.findIndex((g) => g.path === f.path) !== i) f.path = f.path.replace(/(\.[^./]+)?$/, `_${i}$1`); });
const labelOf = new Map(files.map((f) => [f.path, f.label]));
const vault = new Map();
const findings = huntSecrets(files, vault);
// one finding per case (some lines trigger two rules)
const perCase = [...new Map(findings.map((f) => [f.source, f])).values()];
const totalReal = CASES.filter((c) => c[0] === 'real').length;

function score(name, judged) {
  let tp = 0, fp = 0;
  for (const f of judged) {
    const predictedReal = f.verdict === 'real';
    if (!predictedReal) continue;
    if (labelOf.get(f.source) === 'real') tp++; else fp++;
  }
  const r = { strategy: name, alerts: tp + fp, truePositives: tp, falsePositives: fp, missedReal: totalReal - tp,
    precision: +(tp / Math.max(1, tp + fp)).toFixed(3), recall: +(tp / totalReal).toFixed(3) };
  console.log(r);
  return r;
}

const results = [];
results.push(score('Regex scanner only', perCase.map((f) => ({ ...f, verdict: 'real' }))));
const rules = await triage(perCase, async () => { throw new Error('rules only'); });
results.push(score('Rules (path/placeholder heuristics)', rules.secrets));
const one = await triage(perCase, callJson);
results.push(score('One-shot LLM triage', one.secrets));

// Investigator with tools, in batches of 21 findings
const judged = [];
for (let i = 0; i < perCase.length; i += 21) {
  const batch = perCase.slice(i, i + 21);
  const inv = await investigate({ files, findings: batch }, (p, m) => process.stdout.write('.'), {});
  judged.push(...applyVerdicts(batch, inv.items, 'agent'));
}
console.log();
results.push(score('Investigator agent (tools)', judged));

const out = { date: new Date().toISOString().slice(0, 10), cases: CASES.length, realCases: totalReal, flaggedByScanner: perCase.length, results };
fs.writeFileSync('bench/results.json', JSON.stringify(out, null, 2));
fs.writeFileSync('public/bench.json', JSON.stringify(out));
