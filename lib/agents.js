/**
 * Incident Copilot: a pipeline of specialised agents run by an orchestrator.
 *
 *   Recon ──► Secret Hunter ──┐
 *         └─► Dependency Auditor ─┴─► Triage (LLM) ─► Remediation (LLM) ─► Reporter (LLM)
 *
 * Deterministic tools (scanner, OSV) find evidence; LLM agents judge, plan and explain.
 * Guardrails: raw secrets never leave the process (LLMs only see redacted lines),
 * every LLM answer is schema-validated and clamped, and each LLM step has a
 * deterministic fallback so a rate limit or outage still produces a report.
 */
import { scanText, redactText, sortFindings, RULES } from './scanner.js';
import { parseManifest, checkDependencies } from './deps.js';
import { fetchRepo } from './repo.js';
import { callJson } from './llm.js';
import { scanHistory } from './history.js';
import { investigate } from './investigator.js';
import { buildPatch, verifyPatch } from './fixer.js';

const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];
const VERDICTS = ['real', 'likely_test', 'example'];
const TEST_PATH = /(^|\/)(tests?|__tests__|spec|fixtures?|examples?|samples?|docs?|mocks?)(\/|$)|\.(test|spec)\.|example|sample/i;
const MANIFEST = /(^|\/)(package\.json|requirements[^/]*\.txt)$/;

const clampEnum = (v, list, dflt) => (list.includes(String(v)) ? String(v) : dflt);
const clampNum = (v, lo, hi, dflt) => (Number.isFinite(Number(v)) ? Math.max(lo, Math.min(hi, Number(v))) : dflt);

/* ---------------- deterministic agents ---------------- */

/**
 * @param files  HEAD files
 * @param vault  Map that receives id -> raw secret. It stays on the server; findings carry masked values only.
 */
export function huntSecrets(files, vault = new Map()) {
  const found = [];
  for (const f of files) {
    const lines = f.text.split(/\r?\n/);
    for (const hit of scanText(f.text, { source: f.path, includeSecret: true })) {
      const { secret, column, ...safe } = hit;
      found.push({
        ...safe,
        _secret: secret,
        // Guardrail: the only copy of the code line that leaves this function is redacted.
        context: redactText(lines[hit.line - 1] || '').text.trim().slice(0, 240),
        testPath: TEST_PATH.test(f.path),
        inHead: true
      });
    }
  }
  return sortFindings(found).map((f, i) => {
    const { _secret, ...safe } = f;
    const id = `S${i + 1}`;
    vault.set(id, _secret);
    return { ...safe, id };
  });
}

/** Attach git-history facts to HEAD findings and add secrets that only survive in history. */
export function mergeHistory(secrets, hist, vault, now = Date.now()) {
  const byRaw = new Map(secrets.map((f) => [`${f.ruleId}:${vault.get(f.id)}`, f]));
  const out = secrets.map((f) => ({ ...f }));
  const index = new Map(out.map((f) => [f.id, f]));
  let n = 0;
  for (const h of hist.secrets) {
    const raw = h.finding.secret;
    const facts = {
      introduced: h.firstCommit.date, commit: h.firstCommit.oid.slice(0, 7), author: h.firstCommit.author,
      commitMessage: h.firstCommit.message.slice(0, 120), daysExposed: Math.max(0, Math.floor((now - Date.parse(h.firstCommit.date)) / 86400000)),
      paths: h.paths.slice(0, 5)
    };
    const head = byRaw.get(`${h.finding.ruleId}:${raw}`);
    if (head) { index.get(head.id).history = facts; continue; }
    if (out.some((f) => f.inHead === false && vault.get(f.id) === raw)) continue;
    const id = `H${++n}`;
    vault.set(id, raw);
    out.push({
      ruleId: h.finding.ruleId, name: h.finding.name, severity: h.finding.severity, source: h.finding.source, line: h.finding.line,
      masked: h.finding.masked, remediation: h.finding.remediation, context: h.finding.context,
      testPath: TEST_PATH.test(h.finding.source), inHead: false, history: facts, id
    });
  }
  return out;
}

export async function auditDependencies(files, fetchFn = fetch) {
  const manifests = files.filter((f) => MANIFEST.test(f.path)).slice(0, 6);
  const deps = [];
  for (const m of manifests) {
    try {
      for (const d of parseManifest(m.text)) deps.push({ ...d, manifest: m.path });
    } catch { /* unparsable manifest: ignore */ }
  }
  const unique = [...new Map(deps.map((d) => [`${d.ecosystem}:${d.name}@${d.version}`, d])).values()];
  if (!unique.length) return { manifests: manifests.map((m) => m.path), deps: 0, vulns: [] };
  const raw = await checkDependencies(unique, fetchFn);
  const vulns = raw.map((v, i) => ({
    ...v,
    id: `D${i + 1}`,
    advisory: v.id,
    manifest: unique.find((d) => d.name === v.package)?.manifest
  }));
  return { manifests: manifests.map((m) => m.path), deps: unique.length, vulns: sortFindings(vulns) };
}

export function riskScore(secrets, vulns) {
  const w = { CRITICAL: 25, HIGH: 12, MEDIUM: 5, LOW: 1 };
  let s = 0;
  for (const f of secrets) if (f.verdict === 'real') s += w[f.severity] || 0;
  let d = 0;
  for (const v of vulns) d += (w[v.severity] || 0) / 4;
  // Dependencies alone cap at 60: an exposed live credential is what makes an incident critical.
  return Math.min(100, Math.round(s + Math.min(60, d)));
}

/* ---------------- LLM agents ---------------- */

const TRIAGE_SCHEMA = {
  type: 'object',
  properties: {
    items: {
      type: 'array',
      items: {
        type: 'object',
        properties: {
          id: { type: 'string' },
          verdict: { type: 'string', enum: VERDICTS },
          severity: { type: 'string', enum: SEVERITIES },
          confidence: { type: 'number' },
          reason: { type: 'string' }
        },
        required: ['id', 'verdict', 'severity', 'confidence', 'reason']
      }
    }
  },
  required: ['items']
};

export async function triage(secrets, llm) {
  const batch = secrets.slice(0, 40);
  if (!batch.length) return { secrets, fallback: false };
  const prompt = JSON.stringify(batch.map((f) => ({
    id: f.id, type: f.name, ruleSeverity: f.severity, file: f.source, line: f.line,
    inTestOrDocsPath: f.testPath, maskedValue: f.masked, redactedLine: f.context,
    inHead: f.inHead !== false, daysPublic: f.history?.daysExposed
  })));
  try {
    const out = await llm({
      system: 'You are a senior application-security triage agent. For each candidate leaked secret decide if it is a real credential ("real"), a test/fixture value ("likely_test"), or a documentation example/placeholder ("example"). Use the file path, the variable names and the redacted line. Well-known public examples such as AKIAIOSFODNN7EXAMPLE are "example". Adjust severity for real exposure (a production DB password is CRITICAL; a test fixture is LOW). confidence is 0..1. reason: one short sentence. Values are redacted on purpose; never ask for them.',
      prompt,
      schema: TRIAGE_SCHEMA
    });
    return { fallback: false, meta: out, secrets: applyVerdicts(secrets, out.data.items, 'llm') };
  } catch (e) {
    return { fallback: true, error: e.message, secrets: secrets.map((f) => ({ ...f, ...fallbackVerdict(f), triagedBy: 'rules' })) };
  }
}

/** Validate and clamp agent verdicts; anything missing falls back to rules. */
export function applyVerdicts(secrets, items, by) {
  const byId = new Map((items || []).map((i) => [i.id, i]));
  return secrets.map((f) => {
    const t = byId.get(f.id);
    if (!t) return { ...f, ...fallbackVerdict(f), triagedBy: 'rules' };
    return {
      ...f,
      verdict: clampEnum(t.verdict, VERDICTS, 'real'),
      severity: clampEnum(t.severity, SEVERITIES, f.severity),
      confidence: clampNum(t.confidence, 0, 1, 0.5),
      reason: String(t.reason || '').slice(0, 300),
      triagedBy: by
    };
  });
}

function fallbackVerdict(f) {
  const example = /EXAMPLE|xxxx|your[_-]?|changeme|placeholder/i.test(f.context);
  if (example) return { verdict: 'example', severity: 'LOW', confidence: 0.6, reason: 'Looks like a placeholder value.' };
  if (f.testPath) return { verdict: 'likely_test', severity: 'LOW', confidence: 0.5, reason: 'Found in a test, example or docs path.' };
  return { verdict: 'real', severity: f.severity, confidence: 0.5, reason: 'No sign that this is a test value; treat as real.' };
}

const PLAN_SCHEMA = {
  type: 'object',
  properties: {
    actions: {
      type: 'array',
      items: {
        type: 'object',
        properties: {
          findingIds: { type: 'array', items: { type: 'string' } },
          priority: { type: 'string', enum: ['P0', 'P1', 'P2'] },
          title: { type: 'string' },
          steps: { type: 'array', items: { type: 'string' } },
          codeFix: { type: 'string' }
        },
        required: ['findingIds', 'priority', 'title', 'steps']
      }
    }
  },
  required: ['actions']
};

export async function remediate(secrets, vulns, llm) {
  const real = secrets.filter((f) => f.verdict === 'real');
  const topVulns = vulns.slice(0, 25);
  if (!real.length && !topVulns.length) return { actions: [], fallback: false };
  const prompt = JSON.stringify({
    secrets: real.map((f) => ({ id: f.id, type: f.name, severity: f.severity, file: f.source, line: f.line, redactedLine: f.context, ruleAdvice: f.remediation, stillInCode: f.inHead !== false, daysPublic: f.history?.daysExposed, introducedInCommit: f.history?.commit })),
    vulnerabilities: topVulns.map((v) => ({ id: v.id, package: v.package, version: v.version, advisory: v.advisory, cves: v.aliases, severity: v.severity, fixedIn: v.fixedIn, summary: v.summary, manifest: v.manifest }))
  });
  try {
    const out = await llm({
      system: 'You are an incident-response remediation agent. Group findings into concrete actions, most urgent first. P0 = rotate/revoke exposed credentials now (a secret deleted from the code but still in git history is STILL exposed: rotate it, and purge history with git filter-repo only after rotating); P1 = upgrade vulnerable dependencies or remove secrets from code; P2 = hardening. steps: imperative, specific (which console, which file, which version). codeFix: a short code snippet that reads the secret from an environment variable, or the exact dependency bump (e.g. "lodash: 4.17.15 -> 4.17.21"); empty string if not applicable. Never invent secret values. Use only the finding ids you were given.',
      prompt,
      schema: PLAN_SCHEMA
    });
    const ids = new Set([...real.map((f) => f.id), ...topVulns.map((v) => v.id)]);
    const actions = (out.data.actions || []).map((a) => ({
      findingIds: (a.findingIds || []).filter((i) => ids.has(i)),
      priority: clampEnum(a.priority, ['P0', 'P1', 'P2'], 'P1'),
      title: String(a.title || '').slice(0, 160),
      steps: (a.steps || []).map((s) => String(s).slice(0, 400)).slice(0, 8),
      codeFix: String(a.codeFix || '').slice(0, 1200)
    })).filter((a) => a.findingIds.length && a.title);
    return { actions, fallback: false, meta: out };
  } catch (e) {
    return { actions: fallbackPlan(real, topVulns), fallback: true, error: e.message };
  }
}

function fallbackPlan(real, vulns) {
  const actions = real.map((f) => ({ findingIds: [f.id], priority: 'P0', title: `Rotate ${f.name} in ${f.source}`, steps: [f.remediation], codeFix: '' }));
  const byPkg = new Map();
  for (const v of vulns) if (v.fixedIn) byPkg.set(v.package, v);
  for (const v of byPkg.values()) actions.push({ findingIds: [v.id], priority: 'P1', title: `Upgrade ${v.package} to ${v.fixedIn}`, steps: [`Update ${v.manifest || 'the manifest'}: ${v.package} ${v.version} -> ${v.fixedIn}`], codeFix: `${v.package}: ${v.version} -> ${v.fixedIn}` });
  return actions;
}

const REPORT_SCHEMA = {
  type: 'object',
  properties: {
    headline: { type: 'string' },
    executiveSummary: { type: 'string' },
    markdown: { type: 'string' }
  },
  required: ['headline', 'executiveSummary', 'markdown']
};

export async function report(ctx, llm) {
  const facts = {
    repository: `${ctx.repo.owner}/${ctx.repo.repo}`,
    filesScanned: ctx.repo.files, riskScore: ctx.risk,
    secrets: ctx.secrets.map((f) => ({ id: f.id, type: f.name, verdict: f.verdict, severity: f.severity, file: f.source, line: f.line, reason: f.reason, stillInCode: f.inHead !== false, daysPublic: f.history?.daysExposed })),
    history: ctx.history, verification: ctx.verification,
    patch: ctx.patch && { secretsMovedToEnv: ctx.patch.fixedSecrets.length, dependencyBumps: ctx.patch.bumps.map((b) => `${b.pkg} ${b.from} -> ${b.to}`), manual: ctx.patch.manual },
    vulnerabilities: ctx.vulns.slice(0, 25).map((v) => ({ id: v.id, package: v.package, version: v.version, advisory: v.advisory, severity: v.severity, fixedIn: v.fixedIn })),
    actions: ctx.actions
  };
  try {
    const out = await llm({
      system: 'You are the incident reporter agent. Write a concise security incident report in GitHub Markdown for engineering leads, using only the facts given. Sections: Summary, Timeline (when secrets became public, from history facts), Exposed credentials, Vulnerable dependencies, Automated fix and verification (state the measured verification numbers exactly), Action plan (by priority), Prevention. Refer to findings by id. Never include secret values. Never claim the incident is resolved: moving a secret to an environment variable does not revoke it, and anything that was public (including in git history) must still be rotated. headline: max 12 words. executiveSummary: 2 sentences for a non-technical manager.',
      prompt: JSON.stringify(facts),
      schema: REPORT_SCHEMA
    });
    let markdown = String(out.data.markdown || '');
    // Some model versions double-escape newlines inside the JSON string.
    if (!markdown.includes('\n') || (markdown.match(/\\n/g) || []).length > (markdown.match(/\n/g) || []).length) markdown = markdown.replace(/\\n/g, '\n');
    return { ...out.data, markdown, fallback: false, meta: out };
  } catch (e) {
    const real = ctx.secrets.filter((f) => f.verdict === 'real').length;
    return {
      fallback: true, error: e.message,
      headline: `${real} exposed credentials, ${ctx.vulns.length} vulnerable dependencies`,
      executiveSummary: `Risk score ${ctx.risk}/100 for ${facts.repository}.`,
      markdown: `# Incident report: ${facts.repository}\n\nRisk score: **${ctx.risk}/100**\n\n` +
        ctx.actions.map((a) => `- **${a.priority}** ${a.title} (${a.findingIds.join(', ')})`).join('\n')
    };
  }
}

/* ---------------- orchestrator ---------------- */

const publicFinding = (f) => f; // findings never contain raw values; kept as a hook for future fields

/**
 * Replace every raw secret from the vault that appears anywhere in an event with a masked form.
 * @param {object} event
 * @param {Map<string,string>} vault
 */
export function scrubSecrets(event, vault) {
  let json = JSON.stringify(event);
  let changed = false;
  const tokens = new Set();
  for (const raw of vault.values()) {
    if (typeof raw !== 'string') continue;
    tokens.add(raw);
    // a connection string's password is a secret on its own, so mask it when quoted alone
    const pass = raw.match(/^[a-z][a-z0-9+.-]*:\/\/[^:/@\s]*:([^@\s]+)@/i)?.[1];
    if (pass) tokens.add(pass);
  }
  for (const raw of [...tokens].sort((a, b) => b.length - a.length)) {
    if (raw.length < 6) continue;
    const enc = JSON.stringify(raw).slice(1, -1);
    if (!json.includes(enc)) continue;
    json = json.split(enc).join(JSON.stringify(`${raw.slice(0, 4)}****`).slice(1, -1));
    changed = true;
  }
  return changed ? JSON.parse(json) : event;
}

/**
 * Run the whole pipeline and stream trace events.
 * @param {string} repoUrl
 * @param {(event:object)=>void} emit
 */
export async function runIncident(repoUrl, emit, { fetchFn = fetch, llmCall = callJson, investigateFn = investigate, historyFn = scanHistory, resolveFn } = {}) {
  const t0 = Date.now();
  const vault = new Map(); // id -> raw secret, never emitted
  // Last line of defence: model text (verdict reasons, plan, report) is free text, so a raw value
  // that appears in it, quoted or guessed, is masked before the event leaves the server.
  const send = emit;
  emit = (e) => send(scrubSecrets(e, vault));
  const trace = (agent, phase, msg, data) => emit({ type: 'trace', agent, phase, msg, data, t: Date.now() - t0 });
  const onLlm = (agent) => (e) => trace(agent, e.type, e.type === 'retry'
    ? `${e.model} answered ${e.status}; retrying in ${e.waitMs} ms`
    : `falling back from ${e.model} (${e.reason})`);
  const llmFor = (agent) => (opts) => llmCall({ ...opts, onEvent: onLlm(agent) });

  trace('Recon', 'start', `Downloading ${repoUrl}`);
  const repo = await fetchRepo(repoUrl, fetchFn, resolveFn ? { resolve: resolveFn } : undefined);
  trace('Recon', 'done', `${repo.files.length} text files from ${repo.owner}/${repo.repo}@${String(repo.ref).slice(0, 7)} (${repo.skipped} skipped)`);

  trace('History Detective', 'start', 'Cloning git history in memory to find secrets that were "deleted" but are still public');
  const histP = historyFn({ owner: repo.owner, repo: repo.repo })
    .catch((e) => ({ error: e.message, secrets: [], commits: 0, blobsScanned: 0 }));
  trace('Dependency Auditor', 'start', 'Looking for package.json / requirements.txt and querying OSV.dev');
  const depsP = auditDependencies(repo.files, fetchFn).catch((e) => ({ manifests: [], deps: 0, vulns: [], error: e.message }));

  trace('Secret Hunter', 'start', `Scanning ${repo.files.length} files with ${RULES.length} detectors`);
  const headSecrets = huntSecrets(repo.files, vault);
  trace('Secret Hunter', 'done', `${headSecrets.length} candidate secrets at HEAD (values redacted before any LLM call)`);

  const deps = await depsP;
  trace('Dependency Auditor', deps.error ? 'error' : 'done',
    deps.error ? `OSV unavailable: ${deps.error}` : `${deps.deps} dependencies in ${deps.manifests.length} manifests, ${deps.vulns.length} advisories`);

  const hist = await histP;
  const rawSecrets = mergeHistory(headSecrets, hist, vault);
  const historyOnly = rawSecrets.filter((f) => f.inHead === false).length;
  trace('History Detective', hist.error ? 'error' : 'done', hist.error
    ? `History unavailable (${hist.error}); continuing with HEAD only`
    : `${hist.commits} commits, ${hist.blobsScanned} file versions scanned: ${historyOnly} secrets deleted from code but still public in history${hist.truncated ? ' (time budget reached)' : ''}`);
  emit({ type: 'evidence', secrets: rawSecrets.map(publicFinding), vulns: deps.vulns, manifests: deps.manifests, history: { commits: hist.commits || 0, historyOnly } });

  // Investigator: autonomous, tool-using. Falls back to one-shot triage, then to rules.
  let secrets;
  if (rawSecrets.length) {
    trace('Investigator', 'start', `Investigating ${rawSecrets.length} candidates with tools: read_file, search_code, finding_history`);
    try {
      const inv = await investigateFn({ files: repo.files, findings: rawSecrets }, (phase, msg) => trace('Investigator', phase, msg), { onEvent: onLlm('Investigator'), fetchFn });
      secrets = applyVerdicts(rawSecrets, inv.items, 'agent');
      const c = VERDICTS.map((v) => `${secrets.filter((f) => f.verdict === v).length} ${v}`).join(', ');
      trace('Investigator', 'done', `${c} after ${inv.steps} reasoning steps (${inv.model})`);
    } catch (e) {
      trace('Investigator', 'fallback', `Agent loop failed (${e.message}); using one-shot triage`);
      const tri = await triage(rawSecrets, llmFor('Investigator'));
      secrets = tri.secrets;
      trace('Investigator', 'fallback', tri.fallback ? `LLM unavailable; rule-based triage` : `one-shot triage done (${tri.meta?.model})`);
    }
  } else {
    secrets = [];
    trace('Investigator', 'done', 'Nothing to investigate');
  }
  const risk = riskScore(secrets, deps.vulns);
  emit({ type: 'triage', secrets: secrets.map(publicFinding), risk });

  trace('Remediation', 'start', 'Building a prioritised action plan');
  const plan = await remediate(secrets, deps.vulns, llmFor('Remediation'));
  trace('Remediation', plan.fallback ? 'fallback' : 'done',
    plan.fallback ? `LLM unavailable (${plan.error}); built rule-based plan with ${plan.actions.length} actions` : `${plan.actions.length} actions (${plan.meta?.model}, ${plan.meta?.ms} ms)`);
  emit({ type: 'plan', actions: plan.actions });

  trace('Fixer', 'start', 'Writing a patch: secrets to environment variables, vulnerable packages to fixed versions');
  const patch = buildPatch(repo.files, secrets, vault, deps.vulns);
  trace('Fixer', 'done', `${patch.fixedSecrets.length} secrets moved to env vars, ${patch.bumps.length} packages bumped, ${patch.manual.length} need manual action`);
  trace('Verifier', 'start', 'Re-scanning the patched files and re-querying OSV.dev');
  let verification;
  try {
    verification = await verifyPatch(patch, vault, deps.vulns, fetchFn);
    const ok = verification.stillLeaking === 0;
    trace('Verifier', ok ? 'done' : 'error', `${ok ? '' : '✗ '}${verification.secretsRemoved} secrets removed, ${verification.stillLeaking} still in patched code; advisories ${verification.vulnsBefore} → ${verification.vulnsAfter}`);
  } catch (e) {
    verification = { error: e.message };
    trace('Verifier', 'error', `Verification failed: ${e.message}`);
  }
  emit({ type: 'patch', diff: patch.diff, fixedSecrets: patch.fixedSecrets, bumps: patch.bumps, manual: patch.manual, verification });

  trace('Reporter', 'start', 'Writing the incident report');
  const rep = await report({
    repo: { ...repo, files: repo.files.length }, secrets, vulns: deps.vulns, actions: plan.actions, risk,
    history: { commitsScanned: hist.commits || 0, secretsOnlyInHistory: historyOnly }, verification, patch
  }, llmFor('Reporter'));
  trace('Reporter', rep.fallback ? 'fallback' : 'done', rep.fallback ? 'LLM unavailable; template report' : `Report ready (${rep.meta?.model}, ${rep.meta?.ms} ms)`);
  emit({ type: 'report', headline: rep.headline, executiveSummary: rep.executiveSummary, markdown: rep.markdown });

  emit({ type: 'done', ms: Date.now() - t0, risk });
}
