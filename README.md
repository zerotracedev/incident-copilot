# 🛡️ Incident Copilot

**Multi-agent incident response for leaked secrets and vulnerable dependencies in GitHub repositories.**

Paste a public GitHub repo. Nine agents download it, scan the code **and its full git history**, check dependencies, investigate every candidate with tools, write a real patch, **verify the patch**, and produce an incident report, streaming every step live in about 20 seconds.

- **Live demo:** https://incident-copilot-tau.vercel.app
- **Mirror (Render, for networks that block vercel.app):** https://incident-copilot-cq3i.onrender.com. The free instance sleeps when idle, so the first load can take up to a minute.
- **Demo video (2:40):** https://youtu.be/WmgvYARpQeM
- **Demo repository with planted (fake) leaks:** https://github.com/zerotracedev/incident-demo-shop
- **Architecture:** [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)

## Measured results
Labelled benchmark (`bench/`): 62 lines from real-world-style files, 25 real leaks and 37 decoys (test fixtures, docs examples, mocks, local-dev values). Same scanner output for every strategy, average of 3 runs:

| Strategy | Alerts | False alarms | Real leaks missed | Precision | Recall |
|---|---|---|---|---|---|
| Regex scanner only | 45 | 20 | 0 | 55.6% | 100% |
| Rules (path / placeholder heuristics) | 30 | 5 | 0 | 83.3% | 100% |
| One-shot LLM triage | 28 | 3 | 0 | 89.3% | 100% |
| **Investigator agent (tools)** | **25.7** | **0.67** | **0** | **97.4%** | **100%** |

The Investigator cuts false alarms by 97% without missing a real leak. Because the agent removes noise, the scanner can be aggressive (it now also flags unquoted values in YAML / .properties / compose files), which is what took recall from 88% to 100%. Reproduce: `node bench/run.mjs`. The benchmark is small and hand-built; treat it as evidence, not proof.

## Why
Secret scanners are noisy: most hits are test fixtures or docs examples, so real leaks get ignored. Deleting a leaked key from the code doesn't un-leak it: it stays public in git history. Dependency scanners dump hundreds of advisories with no fix. Incident Copilot keeps deterministic detection where it is reliable and uses agents where judgement is needed, then **closes the loop with a verified patch**.

## Agents
| Agent | Kind | Job |
|---|---|---|
| Recon | tool | Downloads the repo tarball (pure-JS tar reader, no token) |
| Secret Hunter | tool | 15 detectors (AWS, GitHub, GitLab, Stripe, Slack, Google, OpenAI, JWT, private keys, DB URLs, passwords, config values). Redacts every line |
| History Detective | tool | Clones git history in memory (isomorphic-git), scans every unique file version: when each secret became public, and secrets deleted from the code but still in history |
| Dependency Auditor | tool | `package.json` / `requirements*.txt` against OSV.dev |
| **Investigator** | autonomous agent | Gemini with function calling: decides to `read_file`, `search_code`, `finding_history`, then submits a verdict (real / test / example), severity and evidence for every finding |
| Remediation | LLM | P0/P1/P2 action plan with concrete steps |
| Fixer | tool | Writes a unified diff: secrets to language-specific env lookups + `.env.example`, vulnerable packages to fixed versions (flags major upgrades) |
| Verifier | tool | Re-scans the patched files and re-queries OSV: "0 secrets left, advisories 17 → 1" |
| Reporter | LLM | Markdown incident report with timeline and verified numbers |

## Guardrails
- **Secrets never reach the model.** Raw values live only in a server-side vault map. LLMs and tools see masked values and redacted lines; the diff shown to users is redacted too. As a last line of defence every outgoing event is scrubbed against the vault, so a model that quotes a value (for example the well-known AWS example key) cannot put it on screen. Tests assert no raw secret appears in any streamed event.
- **Structured, validated outputs.** JSON schemas / typed function calls; enums clamped, unknown finding IDs dropped, missing verdicts fall back to rules.
- **Failure handling.** Timeouts, exponential backoff with jitter on 429/5xx, model fallback chain, bounded agent loop (8 steps, then forced `submit_verdicts`), deterministic fallback for every LLM step, time budget for history. A run always completes.
- **Abuse limits.** Repo size cap, file caps, history depth cap, per-IP rate limit.

## Run locally
```bash
echo "GEMINI_API_KEY=your-key" > .env   # free key from aistudio.google.com
npm run dev                             # http://localhost:3000
npm test                                # 11 tests, no network or API key needed
node scripts/trace.mjs https://github.com/zerotracedev/incident-demo-shop out.ndjson   # full run in the terminal, saves the agent trace
```
A recorded trace of a real run, with every agent step and tool call, is in [docs/traces](docs/traces).
Node 20+. Two dependencies: isomorphic-git and memfs (in-memory git history).

## Deploy
Vercel: import the repo, set `GEMINI_API_KEY`, deploy. `api/run.js` is the streaming function, `public/` the UI.

## Credits and disclosure
Everything here was built during the Zyrelyx submission window (December 2026).
- `lib/scanner.js` (secret detectors) and `lib/deps.js` (OSV.dev lookup) started as code from our own SecGuard project (github.com/zerotracedev/secguard, also written in December 2026, MIT). Here they were extended with the `config-password` detector and raw-value capture for the vault. All agents, orchestration, prompts, the Investigator, History Detective, Fixer, Verifier, benchmark and UI are new for this entry.
- Third-party components: [isomorphic-git](https://isomorphic-git.org) and [memfs](https://github.com/streamich/memfs) (MIT), the Google Gemini API, the OSV.dev API, Vercel Functions, Inter and JetBrains Mono fonts (OFL).
- The benchmark cases in `bench/cases.mjs` were written and labelled by us. They are synthetic and meant to be reproduced with `node bench/run.mjs`; results vary slightly between runs, which is why we report the average of 3.
- All credentials in the demo repo are fake.

## License
MIT
