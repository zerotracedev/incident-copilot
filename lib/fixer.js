/**
 * Fixer + Verifier.
 * Fixer turns the action plan into a real, applyable patch:
 *   - hard-coded secrets -> environment variable lookups (language aware) + .env.example
 *   - vulnerable dependencies -> the lowest version that fixes every known advisory
 * Verifier then re-scans the patched files and re-queries OSV.dev for the patched
 * manifests, so the report states measured results instead of promises.
 */
import { scanText, redactText } from './scanner.js';
import { parseManifest, checkDependencies } from './deps.js';

const RULE_ENV = {
  'aws-access-key': 'AWS_ACCESS_KEY_ID', 'aws-secret-key': 'AWS_SECRET_ACCESS_KEY', 'github-token': 'GITHUB_TOKEN',
  'gitlab-token': 'GITLAB_TOKEN', 'slack-token': 'SLACK_TOKEN', 'slack-webhook': 'SLACK_WEBHOOK_URL', 'stripe-key': 'STRIPE_SECRET_KEY',
  'google-api-key': 'GOOGLE_API_KEY', 'openai-key': 'OPENAI_API_KEY', 'jwt': 'SERVICE_TOKEN', 'db-connection-string': 'DATABASE_URL',
  'generic-password': 'PASSWORD', 'atlassian-api-token': 'ATLASSIAN_API_TOKEN'
};

function envExpr(path, name) {
  if (/\.(m?[jt]sx?|cjs)$/.test(path)) return `process.env.${name}`;
  if (/\.py$/.test(path)) return `os.environ["${name}"]`;
  if (/\.java$|\.kt$/.test(path)) return `System.getenv("${name}")`;
  if (/\.go$/.test(path)) return `os.Getenv("${name}")`;
  if (/\.rb$/.test(path)) return `ENV["${name}"]`;
  if (/\.php$/.test(path)) return `getenv('${name}')`;
  if (/\.cs$/.test(path)) return `Environment.GetEnvironmentVariable("${name}")`;
  return null; // config files: use ${NAME} placeholder without quotes
}

function envName(line, ruleId, used) {
  const m = line.match(/([A-Za-z_][A-Za-z0-9_]*)\s*[:=]/);
  let base = m && !/^(const|let|var|export)$/.test(m[1]) ? m[1] : RULE_ENV[ruleId] || 'SECRET';
  base = base.replace(/([a-z0-9])([A-Z])/g, '$1_$2').replace(/[^A-Za-z0-9_]/g, '_').toUpperCase();
  if (base.length < 4 || /^(KEY|PASS|SECRET|TOKEN|VALUE|DATA|CONFIG|URL)$/.test(base)) base = RULE_ENV[ruleId] || 'SECRET';
  let name = base, i = 2;
  while (used.has(name) && used.get(name) !== line) name = `${base}_${i++}`;
  used.set(name, line);
  return name;
}

/** Replace the secret (and the string literal around it) with an env lookup. */
export function rewriteLine(line, secret, path, name) {
  const expr = envExpr(path, name);
  const quoted = new RegExp(`(["'\`])([^"'\`]*?)${secret.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}([^"'\`]*?)\\1`);
  if (expr && quoted.test(line)) return line.replace(quoted, expr);
  return line.split(secret).join('${' + name + '}');
}

function cmpVer(a, b) {
  const pa = String(a).split(/[.-]/).map((x) => parseInt(x, 10) || 0), pb = String(b).split(/[.-]/).map((x) => parseInt(x, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) if ((pa[i] || 0) !== (pb[i] || 0)) return (pa[i] || 0) - (pb[i] || 0);
  return 0;
}

/** Minimal unified diff for same-length edits (each changed line may expand to several). */
export function unifiedDiff(path, before, after, context = 2, redact = (l) => l) {
  const changed = [];
  for (let i = 0; i < before.length; i++) if (before[i] !== after[i]) changed.push(i);
  if (!changed.length) return '';
  const hunks = [];
  for (const i of changed) {
    const last = hunks[hunks.length - 1];
    if (last && i - last.end <= context * 2) last.end = i; else hunks.push({ start: i, end: i });
  }
  let out = `--- a/${path}\n+++ b/${path}\n`;
  for (const h of hunks) {
    const s = Math.max(0, h.start - context), e = Math.min(before.length - 1, h.end + context);
    const body = [];
    let oldN = 0, newN = 0;
    for (let i = s; i <= e; i++) {
      if (before[i] === after[i]) { body.push(' ' + before[i]); oldN++; newN++; continue; }
      body.push('-' + redact(before[i])); oldN++;
      for (const l of after[i].split('\n')) { body.push('+' + l); newN++; }
    }
    out += `@@ -${s + 1},${oldN} +${s + 1},${newN} @@\n${body.join('\n')}\n`;
  }
  return out;
}

/**
 * @param {Array<{path,text}>} files   HEAD files
 * @param {Array} secrets              triaged findings (inHead, verdict, id, ruleId, source, line)
 * @param {Map<string,string>} vault   finding id -> raw secret (never leaves the server)
 * @param {Array} vulns                dependency advisories
 */
export function buildPatch(files, secrets, vault, vulns) {
  const byPath = new Map(files.map((f) => [f.path, f.text.split('\n')]));
  const patched = new Map();
  const used = new Map();
  const env = new Map();
  const manual = [];
  const fixedSecrets = [];

  for (const f of secrets.filter((s) => s.verdict === 'real' && s.inHead !== false)) {
    const secret = vault.get(f.id);
    const lines = patched.get(f.source) || byPath.get(f.source)?.slice();
    if (!secret || !lines) { manual.push({ id: f.id, why: 'file not found' }); continue; }
    if (f.ruleId === 'private-key' || secret.includes('\n')) { manual.push({ id: f.id, why: `delete ${f.source} and load the key from a secret manager` }); continue; }
    const idx = f.line - 1;
    if (!lines[idx]?.includes(secret)) { manual.push({ id: f.id, why: 'line changed' }); continue; }
    const name = envName(lines[idx], f.ruleId, used);
    lines[idx] = rewriteLine(lines[idx], secret, f.source, name);
    if (/\.py$/.test(f.source) && !lines.some((l) => /^\s*import os\b|^\s*import .*\bos\b/.test(l))) lines[0] = 'import os\n' + lines[0];
    patched.set(f.source, lines);
    env.set(name, f.name);
    fixedSecrets.push({ id: f.id, env: name, file: f.source });
  }

  // dependency bumps: highest "fixed" version across a package's advisories
  const target = new Map();
  for (const v of vulns) {
    if (!v.fixedIn || !v.manifest) continue;
    const k = `${v.manifest}::${v.package}`;
    if (!target.has(k) || cmpVer(v.fixedIn, target.get(k).to) > 0) target.set(k, { manifest: v.manifest, pkg: v.package, from: v.version, to: v.fixedIn });
  }
  const bumps = [];
  for (const t of target.values()) {
    const lines = patched.get(t.manifest) || byPath.get(t.manifest)?.slice();
    if (!lines) continue;
    const esc = t.pkg.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const reJson = new RegExp(`("${esc}"\\s*:\\s*")([~^>=<]*)${t.from.replace(/\./g, '\\.')}(")`);
    const reReq = new RegExp(`^(\\s*${esc}\\s*[=~>]=\\s*)${t.from.replace(/\./g, '\\.')}\\b`, 'i');
    const i = lines.findIndex((l) => reJson.test(l) || reReq.test(l));
    if (i < 0) continue;
    lines[i] = lines[i].replace(reJson, `$1$2${t.to}$3`).replace(reReq, `$1${t.to}`);
    patched.set(t.manifest, lines);
    bumps.push({ ...t, major: parseInt(t.to, 10) > parseInt(t.from, 10) });
  }

  let diff = '';
  // The diff shown to users is redacted: removed lines would otherwise repeat the secrets.
  for (const [path, lines] of patched) diff += unifiedDiff(path, byPath.get(path), lines, 2, (l) => redactText(l).text);
  if (env.size) {
    const example = ['# Copy to .env and fill in. Never commit real values.', ...[...env].map(([k, what]) => `${k}=   # ${what}`)];
    diff += `--- /dev/null\n+++ b/.env.example\n@@ -0,0 +1,${example.length} @@\n${example.map((l) => '+' + l).join('\n')}\n`;
  }
  return { diff, patchedFiles: [...patched].map(([path, lines]) => ({ path, text: lines.join('\n') })), fixedSecrets, bumps, manual, env: [...env.keys()] };
}

/** Re-scan patched files and re-query OSV for patched manifests. */
export async function verifyPatch(patch, vault, vulnsBefore, fetchFn = fetch) {
  const raws = new Set(patch.fixedSecrets.map((f) => vault.get(f.id)));
  let stillLeaking = 0;
  for (const f of patch.patchedFiles) {
    for (const hit of scanText(f.text, { source: f.path, includeSecret: true })) if (raws.has(hit.secret)) stillLeaking++;
    for (const r of raws) if (f.text.includes(r)) stillLeaking++;
  }
  let vulnsAfter = null;
  const manifests = patch.patchedFiles.filter((f) => /(^|\/)(package\.json|requirements[^/]*\.txt)$/.test(f.path));
  const touched = new Set(manifests.map((m) => m.path));
  if (manifests.length) {
    const deps = manifests.flatMap((m) => { try { return parseManifest(m.text); } catch { return []; } });
    const after = await checkDependencies(deps, fetchFn);
    const untouchedBefore = vulnsBefore.filter((v) => !touched.has(v.manifest)).length;
    vulnsAfter = after.length + untouchedBefore;
  }
  return { secretsRemoved: patch.fixedSecrets.length, stillLeaking, vulnsBefore: vulnsBefore.length, vulnsAfter: vulnsAfter ?? vulnsBefore.length };
}
