/**
 * Gemini client with the guardrails the agents rely on:
 * structured JSON output (response schema), per-call timeout,
 * retries with exponential backoff on 429/5xx, and model fallback.
 */
const MODELS = (process.env.GEMINI_MODELS || 'gemini-3.5-flash-lite,gemini-flash-lite-latest,gemini-flash-latest')
  .split(',').map((s) => s.trim()).filter(Boolean);
const ENDPOINT = 'https://generativelanguage.googleapis.com/v1beta/models';

export class LlmError extends Error {}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/**
 * @param {object} opts
 * @param {string} opts.system   system instruction
 * @param {string} opts.prompt   user content
 * @param {object} opts.schema   OpenAPI-style response schema
 * @param {(e:object)=>void} [opts.onEvent] trace callback
 * @param {number} [opts.timeoutMs]
 * @returns {Promise<{data:any, model:string, attempts:number, ms:number, usage:object}>}
 */
export async function callJson({ system, prompt, schema, onEvent = () => {}, timeoutMs = 45000, fetchFn = fetch }) {
  const key = process.env.GEMINI_API_KEY;
  if (!key) throw new LlmError('GEMINI_API_KEY is not set');
  const body = JSON.stringify({
    systemInstruction: { parts: [{ text: system }] },
    contents: [{ role: 'user', parts: [{ text: prompt }] }],
    generationConfig: { temperature: 0.2, responseMimeType: 'application/json', responseSchema: schema }
  });

  const started = Date.now();
  let attempts = 0;
  let lastErr;
  for (const model of MODELS) {
    for (let retry = 0; retry < 3; retry++) {
      attempts++;
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), timeoutMs);
      try {
        const res = await fetchFn(`${ENDPOINT}/${model}:generateContent`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'x-goog-api-key': key },
          body,
          signal: ctrl.signal
        });
        if (res.status === 429 || res.status >= 500) {
          const wait = Math.min(8000, 1000 * 2 ** retry) + Math.floor(Math.random() * 300);
          onEvent({ type: 'retry', model, status: res.status, waitMs: wait });
          lastErr = new LlmError(`${model} HTTP ${res.status}`);
          await sleep(wait);
          continue;
        }
        if (!res.ok) {
          lastErr = new LlmError(`${model} HTTP ${res.status}: ${(await res.text()).slice(0, 200)}`);
          onEvent({ type: 'fallback', model, reason: `HTTP ${res.status}` });
          break; // try the next model
        }
        const json = await res.json();
        const text = json.candidates?.[0]?.content?.parts?.map((p) => p.text || '').join('') || '';
        let data;
        try { data = JSON.parse(text); } catch {
          lastErr = new LlmError(`${model} returned invalid JSON`);
          onEvent({ type: 'retry', model, status: 'invalid-json', waitMs: 0 });
          continue;
        }
        return { data, model: json.modelVersion || model, attempts, ms: Date.now() - started, usage: json.usageMetadata || {} };
      } catch (e) {
        lastErr = e.name === 'AbortError' ? new LlmError(`${model} timed out after ${timeoutMs} ms`) : e;
        onEvent({ type: 'retry', model, status: e.name === 'AbortError' ? 'timeout' : 'network', waitMs: 500 });
        await sleep(500);
      } finally {
        clearTimeout(timer);
      }
    }
    onEvent({ type: 'fallback', model, reason: lastErr?.message || 'failed' });
  }
  throw lastErr || new LlmError('All models failed');
}
