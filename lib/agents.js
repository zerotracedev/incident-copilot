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

const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];
const VERDICTS = ['real', 'likely_test', 'example'];
const TEST_PATH = /(^|\/)(tests?|__tests__|spec|fixtures?|examples?|samples?|docs?|mocks?)(\/|$)|\.(test|spec)\.|example|sample/i;
const MANIFEST = /(^|\/)(package\.json|requirements[^/]*\.txt)$/;

const clampEnum = (v, list, dflt) => (list.includes(String(v)) ? String(v) : dflt);
const clampNum = (v, lo, hi, dflt) => (Number.isFinite(Number(v)) ? Math.max(lo, Math.min(hi, Number(v))) : dflt);

/* ---------------- deterministic agents ---------------- */

export function huntSecrets(files) {
  const findings = [];
  for (const f of files) {
    const lines = f.text.split(/\r?\n/);
    for (const hit of scanText(f.text, { source: f.path })) {
      findings.push({
        ...hit,
        id: `S${findings.length + 1}`,
        // Guardrail: the only copy of the code line that leaves this function is redacted.
        context: redactText(lines[hit.line - 1] || '').text.trim().slice(0, 240),
        testPath: TEST_PATH.test(f.path)
      });
    }
  }
  return sortFindings(findings);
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
    inTestOrDocsPath: f.testPath, maskedValue: f.masked, redactedLine: f.context
  })));
  try {
    const out = await llm({
      system: 'You are a senior application-security triage agent. For each candidate leaked secret decide if it is a real credential ("real"), a test/fixture value ("likely_test"), or a documentation example/placeholder ("example"). Use the file path, the variable names and the redacted line. Well-known public examples such as AKIAIOSFODNN7EXAMPLE are "example". Adjust severity for real exposure (a production DB password is CRITICAL; a test fixture is LOW). confidence is 0..1. reason: one short sentence. Values are redacted on purpose; never ask for them.',
      prompt,
      schema: TRIAGE_SCHEMA
    });
    const byId = new Map((out.data.items || []).map((i) => [i.id, i]));
    return {
      fallback: false,
      meta: out,
      secrets: secrets.map((f) => {
        const t = byId.get(f.id);
        if (!t) return { ...f, ...fallbackVerdict(f), triagedBy: 'rules' };
        return {
          ...f,
          verdict: clampEnum(t.verdict, VERDICTS, 'real'),
          severity: clampEnum(t.severity, SEVERITIES, f.severity),
          confidence: clampNum(t.confidence, 0, 1, 0.5),
          reason: String(t.reason || '').slice(0, 300),
          triagedBy: 'llm'
        };
      })
    };
  } catch (e) {
    return { fallback: true, error: e.message, secrets: secrets.map((f) => ({ ...f, ...fallbackVerdict(f), triagedBy: 'rules' })) };
  }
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
    secrets: real.map((f) => ({ id: f.id, type: f.name, severity: f.severity, file: f.source, line: f.line, redactedLine: f.context, ruleAdvice: f.remediation })),
    vulnerabilities: topVulns.map((v) => ({ id: v.id, package: v.package, version: v.version, advisory: v.advisory, cves: v.aliases, severity: v.severity, fixedIn: v.fixedIn, summary: v.summary, manifest: v.manifest }))
  });
  try {
    const out = await llm({
      system: 'You are an incident-response remediation agent. Group findings into concrete actions, most urgent first. P0 = rotate/revoke exposed credentials now; P1 = upgrade vulnerable dependencies or remove secrets from code; P2 = hardening. steps: imperative, specific (which console, which file, which version). codeFix: a short code snippet that reads the secret from an environment variable, or the exact dependency bump (e.g. "lodash: 4.17.15 -> 4.17.21"); empty string if not applicable. Never invent secret values. Use only the finding ids you were given.',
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
    secrets: ctx.secrets.map((f) => ({ id: f.id, type: f.name, verdict: f.verdict, severity: f.severity, file: f.source, line: f.line, reason: f.reason })),
    vulnerabilities: ctx.vulns.slice(0, 25).map((v) => ({ id: v.id, package: v.package, version: v.version, advisory: v.advisory, severity: v.severity, fixedIn: v.fixedIn })),
    actions: ctx.actions
  };
  try {
    const out = await llm({
      system: 'You are the incident reporter agent. Write a concise security incident report in GitHub Markdown for engineering leads, using only the facts given. Sections: Summary, Exposed credentials, Vulnerable dependencies, Action plan (by priority), Prevention. Refer to findings by id. Never include secret values. headline: max 12 words. executiveSummary: 2 sentences for a non-technical manager.',
      prompt: JSON.stringify(facts),
      schema: REPORT_SCHEMA
    });
    return { ...out.data, fallback: false, meta: out };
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

/**
 * Run the whole pipeline and stream trace events.
 * @param {string} repoUrl
 * @param {(event:object)=>void} emit
 */
export async function runIncident(repoUrl, emit, { fetchFn = fetch, llmCall = callJson } = {}) {
  const t0 = Date.now();
  const trace = (agent, phase, msg, data) => emit({ type: 'trace', agent, phase, msg, data, t: Date.now() - t0 });
  const llmFor = (agent) => (opts) => llmCall({
    ...opts,
    onEvent: (e) => trace(agent, e.type, e.type === 'retry'
      ? `${e.model} answered ${e.status}; retrying in ${e.waitMs} ms`
      : `falling back from ${e.model} (${e.reason})`)
  });

  trace('Recon', 'start', `Downloading ${repoUrl}`);
  const repo = await fetchRepo(repoUrl, fetchFn);
  trace('Recon', 'done', `${repo.files.length} text files from ${repo.owner}/${repo.repo} (${repo.skipped} skipped)`);

  trace('Secret Hunter', 'start', `Scanning ${repo.files.length} files with ${RULES.length} detectors`);
  trace('Dependency Auditor', 'start', 'Looking for package.json / requirements.txt and querying OSV.dev');
  const depsP = auditDependencies(repo.files, fetchFn).catch((e) => ({ manifests: [], deps: 0, vulns: [], error: e.message }));
  const rawSecrets = huntSecrets(repo.files);
  trace('Secret Hunter', 'done', `${rawSecrets.length} candidate secrets (values redacted before any LLM call)`);
  const deps = await depsP;
  trace('Dependency Auditor', deps.error ? 'error' : 'done',
    deps.error ? `OSV unavailable: ${deps.error}` : `${deps.deps} dependencies in ${deps.manifests.length} manifests, ${deps.vulns.length} advisories`);
  emit({ type: 'evidence', secrets: rawSecrets, vulns: deps.vulns, manifests: deps.manifests });

  trace('Triage', 'start', `Classifying ${rawSecrets.length} candidates: real, test fixture or docs example`);
  const tri = await triage(rawSecrets, llmFor('Triage'));
  const counts = VERDICTS.map((v) => `${tri.secrets.filter((f) => f.verdict === v).length} ${v}`).join(', ');
  trace('Triage', tri.fallback ? 'fallback' : 'done',
    tri.fallback ? `LLM unavailable (${tri.error}); used rule-based triage: ${counts}` : (tri.meta ? `${counts} (${tri.meta.model}, ${tri.meta.ms} ms)` : 'Nothing to triage'));

  const secrets = tri.secrets;
  const risk = riskScore(secrets, deps.vulns);
  emit({ type: 'triage', secrets, risk });

  trace('Remediation', 'start', 'Building a prioritised action plan');
  const plan = await remediate(secrets, deps.vulns, llmFor('Remediation'));
  trace('Remediation', plan.fallback ? 'fallback' : 'done',
    plan.fallback ? `LLM unavailable (${plan.error}); built rule-based plan with ${plan.actions.length} actions` : `${plan.actions.length} actions (${plan.meta?.model}, ${plan.meta?.ms} ms)`);
  emit({ type: 'plan', actions: plan.actions });

  trace('Reporter', 'start', 'Writing the incident report');
  const rep = await report({ repo: { ...repo, files: repo.files.length }, secrets, vulns: deps.vulns, actions: plan.actions, risk }, llmFor('Reporter'));
  trace('Reporter', rep.fallback ? 'fallback' : 'done', rep.fallback ? `LLM unavailable; template report` : `Report ready (${rep.meta?.model}, ${rep.meta?.ms} ms)`);
  emit({ type: 'report', headline: rep.headline, executiveSummary: rep.executiveSummary, markdown: rep.markdown });

  emit({ type: 'done', ms: Date.now() - t0, risk });
}
