// Run the full pipeline from the command line and save every streamed event as NDJSON.
// Usage: GEMINI_API_KEY=... node scripts/trace.mjs <github-url> [out.ndjson]
import fs from 'node:fs';
import { runIncident } from '../lib/agents.js';

for (const line of (fs.existsSync('.env') ? fs.readFileSync('.env', 'utf8') : '').split('\n')) {
  const m = line.match(/^([A-Z_]+)=(.*)$/);
  if (m && !process.env[m[1]]) process.env[m[1]] = m[2];
}
const [url, out] = process.argv.slice(2);
if (!url) { console.error('usage: node scripts/trace.mjs <github-url> [out.ndjson]'); process.exit(1); }
const lines = [];
await runIncident(url, (e) => {
  lines.push(JSON.stringify(e));
  if (e.type === 'trace') console.log(`${(e.t / 1000).toFixed(1).padStart(5)}s  ${e.agent.padEnd(18)} ${e.msg}`);
});
if (out) { fs.writeFileSync(out, lines.join('\n') + '\n'); console.log(`\n${lines.length} events -> ${out}`); }
