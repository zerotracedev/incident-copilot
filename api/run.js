/**
 * POST /api/run  { "repo": "https://github.com/owner/repo" }
 * Streams newline-delimited JSON events (trace, evidence, triage, plan, report, done, error).
 */
import { runIncident } from '../lib/agents.js';

const hits = new Map(); // naive per-IP limiter: 6 runs / 10 min per instance
function limited(ip) {
  const now = Date.now();
  const list = (hits.get(ip) || []).filter((t) => now - t < 600000);
  list.push(now);
  hits.set(ip, list);
  return list.length > 6;
}

async function readBody(req) {
  if (req.body && typeof req.body === 'object') return req.body;
  let raw = '';
  for await (const chunk of req) { raw += chunk; if (raw.length > 10000) break; }
  try { return JSON.parse(raw || '{}'); } catch { return {}; }
}

export default async function handler(req, res) {
  if (req.method !== 'POST') { res.statusCode = 405; res.end('POST only'); return; }
  const ip = String(req.headers['x-forwarded-for'] || req.socket?.remoteAddress || '').split(',')[0].trim();
  res.setHeader('Content-Type', 'application/x-ndjson; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Accel-Buffering', 'no');
  const emit = (e) => res.write(JSON.stringify(e) + '\n');
  if (limited(ip)) { emit({ type: 'error', message: 'Rate limit: please wait a few minutes between runs.' }); res.end(); return; }
  const { repo } = await readBody(req);
  try {
    await runIncident(repo, emit);
  } catch (e) {
    emit({ type: 'error', message: e.message || String(e) });
  }
  res.end();
}
