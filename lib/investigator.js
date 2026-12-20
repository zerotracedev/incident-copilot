/**
 * Investigator: an autonomous Gemini agent with tools.
 * It decides what to look at (read code around a finding, search the repo for
 * where a value is used, check git history) before submitting a verdict for
 * every candidate secret. Every tool returns redacted text only.
 */
import { generate } from './llm.js';
import { redactText } from './scanner.js';

const MAX_STEPS = 8;
const VERDICTS = ['real', 'likely_test', 'example'];
const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];

const TOOLS = [{
  functionDeclarations: [
    { name: 'read_file', description: 'Read lines of a file at HEAD (secret values are redacted).', parameters: { type: 'object', properties: { path: { type: 'string' }, from: { type: 'integer' }, to: { type: 'integer' } }, required: ['path'] } },
    { name: 'search_code', description: 'Search all HEAD files for a case-insensitive text (e.g. a variable name) to see where it is used. Returns up to 15 redacted matching lines.', parameters: { type: 'object', properties: { text: { type: 'string' } }, required: ['text'] } },
    { name: 'finding_history', description: 'Git history facts for a finding: commit that introduced it, author date, days exposed publicly, whether it is still in HEAD, other paths it appeared in.', parameters: { type: 'object', properties: { id: { type: 'string' } }, required: ['id'] } },
    { name: 'submit_verdicts', description: 'Final answer. Call exactly once with a verdict for EVERY finding id.', parameters: { type: 'object', properties: { items: { type: 'array', items: { type: 'object', properties: { id: { type: 'string' }, verdict: { type: 'string', enum: VERDICTS }, severity: { type: 'string', enum: SEVERITIES }, confidence: { type: 'number' }, reason: { type: 'string' } }, required: ['id', 'verdict', 'severity', 'confidence', 'reason'] } } }, required: ['items'] } }
  ]
}];

const SYSTEM = `You are the Investigator agent of an incident-response team. You receive candidate leaked secrets found in a GitHub repository (values masked).
Investigate before judging: use read_file to see the surrounding code, search_code to see where a variable is used (production config? tests only?), finding_history to see how long it has been public.
Decide for each finding: "real" (a credential that grants access somewhere), "likely_test" (fixture, local-dev, dummy), or "example" (documentation placeholder, well-known sample like AKIAIOSFODNN7EXAMPLE).
Severity reflects real-world impact and exposure time (production DB or cloud keys public for months = CRITICAL; test values = LOW).
Be efficient: at most ${MAX_STEPS} tool rounds, batch several tool calls in one turn when useful. Finish with submit_verdicts covering every id. reason: one sentence citing the evidence you used.`;

export function makeTools(ctx) {
  const files = new Map(ctx.files.map((f) => [f.path, f.text.split(/\r?\n/)]));
  const red = (l) => redactText(l).text.slice(0, 220);
  return {
    read_file({ path, from = 1, to }) {
      const lines = files.get(path);
      if (!lines) return { error: `not in HEAD: ${path}` };
      const a = Math.max(1, from | 0), b = Math.min(lines.length, (to | 0) || a + 40, a + 80);
      return { path, from: a, to: b, totalLines: lines.length, text: lines.slice(a - 1, b).map((l, i) => `${a + i}: ${red(l)}`).join('\n') };
    },
    search_code({ text }) {
      const q = String(text || '').toLowerCase().slice(0, 80);
      if (q.length < 3) return { error: 'search text too short' };
      const out = [];
      for (const [path, lines] of files) {
        lines.forEach((l, i) => { if (out.length < 15 && l.toLowerCase().includes(q)) out.push(`${path}:${i + 1}: ${red(l.trim())}`); });
      }
      return { matches: out.length, results: out };
    },
    finding_history({ id }) {
      const f = ctx.findings.find((x) => x.id === id);
      if (!f) return { error: `unknown id ${id}` };
      return f.history ? { id, ...f.history, inHead: f.inHead !== false } : { id, note: 'history not available', inHead: f.inHead !== false };
    }
  };
}

/**
 * @returns {Promise<{items:Array, steps:number, model:string}>}
 */
export async function investigate(ctx, trace, opts = {}) {
  const tools = makeTools(ctx);
  const findings = ctx.findings.slice(0, 40);
  const contents = [{
    role: 'user',
    parts: [{ text: 'Candidate secrets:\n' + JSON.stringify(findings.map((f) => ({
      id: f.id, type: f.name, ruleSeverity: f.severity, file: f.source, line: f.line, inHead: f.inHead !== false,
      maskedValue: f.masked, redactedLine: f.context
    }))) }]
  }];
  let model = '';
  for (let step = 1; step <= MAX_STEPS + 1; step++) {
    const forceFinish = step > MAX_STEPS;
    const out = await generate({
      request: {
        systemInstruction: { parts: [{ text: SYSTEM }] },
        contents,
        tools: TOOLS,
        toolConfig: { functionCallingConfig: forceFinish ? { mode: 'ANY', allowedFunctionNames: ['submit_verdicts'] } : { mode: 'ANY' } },
        generationConfig: { temperature: 0.2 }
      },
      onEvent: opts.onEvent,
      fetchFn: opts.fetchFn,
      validate: (json) => (json.candidates?.[0]?.content?.parts || []).some((p) => p.functionCall)
    });
    model = out.model;
    const content = out.json.candidates[0].content;
    contents.push({ role: 'model', parts: content.parts });
    const calls = content.parts.filter((p) => p.functionCall).map((p) => p.functionCall);
    const finish = calls.find((c) => c.name === 'submit_verdicts');
    if (finish) return { items: finish.args?.items || [], steps: step, model };
    const responses = [];
    for (const c of calls) {
      const fn = tools[c.name];
      const result = fn ? fn(c.args || {}) : { error: `unknown tool ${c.name}` };
      trace('tool', `${c.name}(${fmtArgs(c.name, c.args || {})}) → ${summarize(result)}`);
      responses.push({ functionResponse: { name: c.name, response: { result } } });
    }
    contents.push({ role: 'user', parts: responses });
  }
  throw new Error('Investigator did not finish');
}

function fmtArgs(name, a) {
  if (name === 'read_file') return `${a.path}${a.from || a.to ? `:${a.from || 1}-${a.to || ''}` : ''}`;
  if (name === 'search_code') return `"${String(a.text || '').slice(0, 40)}"`;
  if (name === 'finding_history') return a.id || '';
  return JSON.stringify(a).slice(0, 60);
}

function summarize(r) {
  if (r.error) return r.error;
  if (r.matches !== undefined) return `${r.matches} matches`;
  if (r.text !== undefined) return `lines ${r.from}-${r.to} of ${r.totalLines}`;
  if (r.daysExposed !== undefined) return `introduced ${r.introduced?.slice(0, 10)}, ${r.daysExposed} days public${r.inHead ? '' : ', deleted from HEAD'}`;
  return 'ok';
}
