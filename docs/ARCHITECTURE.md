# Architecture

```
Browser (public/index.html)
   │  POST /api/run {repo}          ◄── NDJSON stream: trace | evidence | triage | plan | report | done | error
   ▼
api/run.js  (Vercel function, rate limit, streaming)
   ▼
lib/agents.js  runIncident()  ── orchestrator
   │
   ├─ Recon ............... lib/repo.js      codeload tarball → gunzip → tar reader → text files
   ├─ Secret Hunter ....... lib/scanner.js   14 regex detectors, masking, line redaction     ┐ run in
   ├─ Dependency Auditor .. lib/deps.js      manifests → OSV.dev querybatch + advisory detail ┘ parallel
   │
   ├─ Triage (LLM) ........ verdict / severity / confidence / reason per finding
   ├─ Remediation (LLM) ... P0-P2 actions referencing finding IDs
   └─ Reporter (LLM) ...... Markdown report + executive summary
                 │
                 └─ lib/llm.js  callJson(): Gemini generateContent with responseSchema,
                    timeout, backoff on 429/5xx, model fallback chain
```

## State and context
The orchestrator keeps one run context (repo metadata, findings with stable IDs `S1..`, `D1..`, risk score, actions). Each agent gets only the slice it needs, as JSON:
- Triage: redacted findings.
- Remediation: findings triaged as `real` plus the top 25 advisories.
- Reporter: the facts (counts, verdicts, actions); it is told to use only those facts.

## Failure modes
| Failure | Behaviour |
|---|---|
| Gemini 429 / 5xx | backoff 1s, 2s, 4s (+jitter), then next model |
| Timeout (45 s) | retry, then next model |
| Invalid JSON | retry |
| All models down | rule-based triage, rule-based plan, template report; the trace marks the step as `fallback` |
| OSV down | Dependency Auditor reports an error; the run continues with secrets only |
| LLM returns unknown IDs / enums | dropped / clamped |

## Risk score
`25·CRITICAL + 12·HIGH + 5·MEDIUM + 1·LOW` for real secrets, plus dependency advisories at a quarter weight capped at 60, capped at 100. A live credential is what makes an incident critical.
