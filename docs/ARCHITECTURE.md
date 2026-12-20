# Architecture

```
Browser (public/index.html)
   │  POST /api/run {repo}          ◄── NDJSON stream: trace | evidence | triage | plan | report | done | error
   ▼
api/run.js  (Vercel function, rate limit, streaming)
   ▼
lib/agents.js  runIncident()  ── orchestrator
   │
   ├─ Recon ............... lib/repo.js          codeload tarball → gunzip → tar reader → text files
   ├─ Secret Hunter ....... lib/scanner.js       15 detectors; raw values go to a server-side vault  ┐
   ├─ History Detective ... lib/history.js       in-memory clone, unique blobs per commit diff        │ parallel
   ├─ Dependency Auditor .. lib/deps.js          manifests → OSV.dev                                  ┘
   │
   ├─ Investigator ........ lib/investigator.js  Gemini function-calling loop:
   │                                             read_file / search_code / finding_history → submit_verdicts
   │                                             (fallback: one-shot triage → rules)
   ├─ Remediation (LLM) ... P0-P2 actions referencing finding IDs
   ├─ Fixer ............... lib/fixer.js         env-var rewrite + .env.example + version bumps → unified diff
   ├─ Verifier ............ lib/fixer.js         re-scan patched files, re-query OSV for patched manifests
   └─ Reporter (LLM) ...... Markdown report with timeline and verified numbers
                 │
                 └─ lib/llm.js  callJson(): Gemini generateContent with responseSchema,
                    timeout, backoff on 429/5xx, model fallback chain
```

## State and context
The orchestrator keeps one run context (repo metadata, findings with stable IDs `S1..`, `D1..`, risk score, actions). Each agent gets only the slice it needs, as JSON:
- Investigator: redacted findings plus tools over HEAD files and history facts; it chooses what to look at.
- Remediation: findings triaged as `real` plus the top 25 advisories.
- Reporter: the facts (counts, verdicts, actions); it is told to use only those facts.

## Failure modes
| Failure | Behaviour |
|---|---|
| Gemini 429 / 5xx | backoff 1s, 2s, 4s (+jitter), then next model |
| Timeout (45 s) | retry, then next model |
| Invalid JSON | retry |
| Agent loop does not finish | after 8 steps the model is forced to call `submit_verdicts`; if that fails, one-shot triage, then rules |
| All models down | rule-based triage, rule-based plan, template report; the trace marks the step as `fallback` |
| History clone slow/fails | 25 s budget, depth 150; on failure the run continues with HEAD only |
| OSV down | Dependency Auditor reports an error; the run continues with secrets only |
| LLM returns unknown IDs / enums | dropped / clamped |

## Risk score
`25·CRITICAL + 12·HIGH + 5·MEDIUM + 1·LOW` for real secrets, plus dependency advisories at a quarter weight capped at 60, capped at 100. A live credential is what makes an incident critical.
