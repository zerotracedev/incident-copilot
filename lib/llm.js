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
 * Low-level call with retries, backoff and model fallback. Returns the raw Gemini response.
 * @returns {Promise<{json:object, model:string, attempts:number, ms:number}>}
 */
export async function generate({ request, onEvent = () => {}, timeoutMs = 45000, fetchFn = fetch, validate = () => true }) {
  const key = process.env.GEMINI_API_KEY;
  if (!key) throw new LlmError('GEMINI_API_KEY is not set');
  const body = JSON.stringify(request);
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
          method: 'POST', headers: { 'Content-Type': 'application/json', 'x-goog-api-key': key }, body, signal: ctrl.signal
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
          break;
        }
        const json = await res.json();
        if (!validate(json)) {
          lastErr = new LlmError(`${model} returned an unusable answer`);
          onEvent({ type: 'retry', model, status: 'invalid-output', waitMs: 0 });
          continue;
        }
        return { json, model: json.modelVersion || model, attempts, ms: Date.now() - started };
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

const textOf = (json) => json.candidates?.[0]?.content?.parts?.map((p) => p.text || '').join('') || '';

/** Structured JSON call (response schema). */
export async function callJson({ system, prompt, schema, onEvent, timeoutMs, fetchFn }) {
  const out = await generate({
    request: {
      systemInstruction: { parts: [{ text: system }] },
      contents: [{ role: 'user', parts: [{ text: prompt }] }],
      generationConfig: { temperature: 0.2, responseMimeType: 'application/json', responseSchema: schema }
    },
    onEvent, timeoutMs, fetchFn,
    validate: (json) => { try { JSON.parse(textOf(json)); return true; } catch { return false; } }
  });
  return { data: JSON.parse(textOf(out.json)), model: out.model, attempts: out.attempts, ms: out.ms, usage: out.json.usageMetadata || {} };
}
