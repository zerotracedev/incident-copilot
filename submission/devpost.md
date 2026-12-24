# Incident Copilot: nine agents that find leaked secrets, even in git history, and ship a verified fix

**Hackathon:** Zyrelyx Global AI Hackathon 2026
**Built with:** Google Gemini API (function calling, structured output), Node.js, Vercel Functions (streaming), isomorphic-git, OSV.dev

## Inspiration
Every week another company leaks a cloud key or database password through a public repository. Scanners already exist, but teams ignore them: most hits are test fixtures or documentation examples, and dependency scanners dump hundreds of advisories with no plan. The bottleneck isn't detection, it's **judgement**: which leak is real, what to do first, and how to explain it to the people who have to act.

## What it does
Paste a public GitHub repository URL. Nine cooperating agents stream their work live:
1. **Recon** downloads the repo.
2. **Secret Hunter** runs 15 detectors and moves raw values into a server-side vault.
3. **History Detective** clones the git history in memory and finds when each secret became public, including secrets that were "deleted" but are still in history.
4. **Dependency Auditor** checks `package.json` / `requirements.txt` against OSV.dev.
5. **Investigator** is an autonomous Gemini agent with tools (`read_file`, `search_code`, `finding_history`). It decides what evidence to gather and then judges each finding: real leak, test fixture or docs example.
6. **Remediation** builds a P0/P1/P2 action plan.
7. **Fixer** writes a real patch: secrets become environment-variable lookups in the right language, plus `.env.example`; vulnerable packages move to fixed versions.
8. **Verifier** re-scans the patched code and re-queries OSV, e.g. "0 secrets left, advisories 17 → 1".
9. **Reporter** writes the incident report with a timeline and the verified numbers.

## Measured results
On a labelled benchmark of 62 cases (25 real leaks, 37 decoys), averaged over 3 runs:

| Strategy | False alarms | Real leaks missed | Precision |
|---|---|---|---|
| Regex scanner only | 20 | 0 | 55.6% |
| One-shot LLM triage | 3 | 0 | 89.3% |
| **Investigator agent with tools** | **0.67** | **0** | **97.4%** |

That's 97% fewer false alarms with no missed leaks. The benchmark and runner are in the repo (`node bench/run.mjs`).

## How we built it
- **Deterministic tools collect evidence; agents judge.** Detection, history and OSV are reproducible. Gemini is used only where reasoning adds value, and the Fixer/Verifier close the loop with measured results.
- **Autonomous Investigator:** a Gemini function-calling loop with three tools, bounded to 8 steps, then forced to call `submit_verdicts`. Every tool call is shown live in the agent trace.
- **Guardrails:** raw secret values never leave the server vault. Tools return redacted lines, the user-facing diff is redacted, and tests assert no raw secret ever appears in a streamed event. All agent outputs are validated: enums clamped, unknown finding IDs dropped, missing verdicts fall back to rules.
- **Resilience:** timeouts, exponential backoff with jitter on 429/5xx, a model fallback chain, a fallback for every LLM step (agent → one-shot → rules), a time budget for history scanning. A run always finishes with a report; fallback steps turn amber in the UI.
- **Stack:** Node.js on Vercel Functions streaming NDJSON, a pure-JS tar reader, isomorphic-git + memfs for in-memory history, the Gemini API, OSV.dev. 10 offline tests.

## Challenges
- Keeping the LLM useful without ever showing it a secret: redaction had to keep enough context (file path, variable name, masked prefix/suffix) for good triage.
- Rate limits on the free tier: solved with backoff, fallback models and deterministic fallbacks.
- Making LLM output safe to render and act on: schemas plus validation instead of trusting free text.

## Accomplishments
- 97% fewer false alarms than a plain scanner on our benchmark, with zero missed real leaks.
- Finds secrets that a HEAD-only scan can't see: deleted from the code, still public in history.
- Closes the loop: a patch plus a verification step instead of a to-do list. On OWASP NodeGoat the verified patch takes dependency advisories from 17 to 1.

## What we learned
Agents work best as narrow specialists with typed inputs and outputs, and the system's reliability comes from the boring parts: validation, fallbacks and traces.

## What's next
GitHub App mode (scan every push, open the fix PR automatically), private repos via OAuth, more ecosystems (Go, Maven, Cargo), and Slack/Jira hand-off of the action plan.

## Credits and disclosure
Everything here was built during the Zyrelyx submission window (December 2026).
- `lib/scanner.js` (secret detectors) and `lib/deps.js` (OSV.dev lookup) started as code from our own SecGuard project (github.com/zerotracedev/secguard, also written in December 2026, MIT). Here they were extended with the `config-password` detector and raw-value capture for the vault. All agents, orchestration, prompts, the Investigator, History Detective, Fixer, Verifier, benchmark and UI are new for this entry.
- Third-party components: [isomorphic-git](https://isomorphic-git.org) and [memfs](https://github.com/streamich/memfs) (MIT), the Google Gemini API, the OSV.dev API, Vercel Functions, Inter and JetBrains Mono fonts (OFL).
- The benchmark cases in `bench/cases.mjs` were written and labelled by us. They are synthetic and meant to be reproduced with `node bench/run.mjs`; results vary slightly between runs, which is why we report the average of 3.
- All credentials in the demo repo are fake.

## Try it
- Live demo: https://incident-copilot-tau.vercel.app
- Mirror (Render, if vercel.app is blocked on your network; first load can take up to a minute): https://incident-copilot-cq3i.onrender.com
- Demo video: https://youtu.be/WmgvYARpQeM
- Source: https://github.com/zerotracedev/incident-copilot
- Demo repo with planted fake leaks: https://github.com/zerotracedev/incident-demo-shop
