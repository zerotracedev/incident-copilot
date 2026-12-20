/**
 * Dependency vulnerability checks using the free OSV.dev database
 * (https://osv.dev), which aggregates GitHub Security Advisories, PyPI, npm,
 * Go, Maven... advisories. No API key needed.
 *
 * parse*() functions are pure and unit-testable; checkDependencies() calls OSV.
 */

/** package.json -> [{name, version, ecosystem}] (exact or ^/~ pinned versions only) */
export function parsePackageJson(text) {
  const json = JSON.parse(text);
  const all = { ...(json.dependencies || {}), ...(json.devDependencies || {}) };
  return Object.entries(all)
    .map(([name, range]) => ({ name, version: String(range).replace(/^[\^~=v]+/, '').trim(), ecosystem: 'npm' }))
    .filter((d) => /^\d+\.\d+/.test(d.version));
}

/** requirements.txt -> [{name, version, ecosystem}] (only "pkg==1.2.3" lines) */
export function parseRequirements(text) {
  return text.split(/\r?\n/)
    .map((l) => l.split('#')[0].trim())
    .map((l) => l.match(/^([A-Za-z0-9_.\-\[\]]+)\s*==\s*([0-9][^\s;]*)/))
    .filter(Boolean)
    .map((m) => ({ name: m[1].replace(/\[.*\]/, ''), version: m[2], ecosystem: 'PyPI' }));
}

/** Guess the format from the content. */
export function parseManifest(text) {
  const trimmed = (text || '').trim();
  if (trimmed.startsWith('{')) return parsePackageJson(trimmed);
  return parseRequirements(trimmed);
}

/** Map an OSV advisory to our severity scale. */
function severityOf(vuln) {
  const label = (vuln.database_specific && vuln.database_specific.severity) || '';
  const upper = String(label).toUpperCase();
  if (upper === 'CRITICAL') return 'CRITICAL';
  if (upper === 'HIGH') return 'HIGH';
  if (upper === 'MODERATE' || upper === 'MEDIUM') return 'MEDIUM';
  if (upper === 'LOW') return 'LOW';
  return 'MEDIUM';
}

/** Find the first fixed version for this package in an advisory, if any. */
function fixedVersion(vuln, name) {
  for (const affected of vuln.affected || []) {
    if (affected.package && affected.package.name !== name) continue;
    for (const range of affected.ranges || []) {
      const fixed = (range.events || []).find((e) => e.fixed);
      if (fixed) return fixed.fixed;
    }
  }
  return null;
}

/**
 * Ask OSV about every dependency.
 * @param {Array<{name, version, ecosystem}>} deps
 * @param {Function} fetchFn  fetch implementation (Forge's global fetch, or node's for tests)
 * @returns {Promise<Array<{package, version, id, summary, severity, fixedIn}>>}
 */
export async function checkDependencies(deps, fetchFn = fetch) {
  if (deps.length === 0) return [];
  const limited = deps.slice(0, 200);

  // 1) Batch query returns only advisory IDs per package.
  const batchRes = await fetchFn('https://api.osv.dev/v1/querybatch', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      queries: limited.map((d) => ({ package: { name: d.name, ecosystem: d.ecosystem }, version: d.version }))
    })
  });
  if (!batchRes.ok) throw new Error(`OSV query failed: HTTP ${batchRes.status}`);
  const batch = await batchRes.json();

  // 2) Fetch details (summary, severity, fix version) for each advisory.
  const results = [];
  const jobs = [];
  (batch.results || []).forEach((r, i) => {
    for (const v of (r.vulns || []).slice(0, 5)) {
      if (jobs.length >= 50) return; // keep within Forge's invocation time limit
      jobs.push((async () => {
        const res = await fetchFn(`https://api.osv.dev/v1/vulns/${encodeURIComponent(v.id)}`);
        const vuln = res.ok ? await res.json() : { id: v.id };
        results.push({
          package: limited[i].name,
          version: limited[i].version,
          id: vuln.id,
          aliases: (vuln.aliases || []).filter((a) => a.startsWith('CVE-')),
          summary: vuln.summary || '(no summary)',
          severity: severityOf(vuln),
          fixedIn: fixedVersion(vuln, limited[i].name)
        });
      })());
    }
  });
  await Promise.all(jobs);
  return results;
}
