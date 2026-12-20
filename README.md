# 🛡️ Incident Copilot

**Multi-agent incident response for leaked secrets and vulnerable dependencies in GitHub repositories.**

Paste a public GitHub repo. Six agents (3 deterministic tool agents, 3 Gemini LLM agents) download it, find leaked credentials and vulnerable dependencies, separate real leaks from test fixtures and documentation examples, build a prioritised fix plan and write an incident report, in about 10 seconds, streaming every step live.

- **Live demo:** _see the Devpost submission_
- **Demo repository with planted (fake) leaks:** https://github.com/zerotracedev/incident-demo-shop
- **Architecture:** [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)

## Why
Secret scanners are noisy: most hits are test fixtures or docs examples, so real leaks get ignored. Dependency scanners dump hundreds of advisories with no plan. Incident Copilot keeps the deterministic detection that is reliable, and adds LLM agents only where judgement is needed: *is this real, what do we do first, how do we explain it.*

## Agents
| Agent | Kind | Job |
|---|---|---|
| Recon | tool | Downloads the repo tarball from codeload.github.com and extracts text files (pure-JS tar reader, no API token) |
| Secret Hunter | tool | 14 detectors (AWS, GitHub, Stripe, Slack, Google, OpenAI, JWT, private keys, DB URLs, passwords...). Redacts every line before it leaves the agent |
| Dependency Auditor | tool | Parses `package.json` / `requirements*.txt`, queries OSV.dev advisories |
| Triage | LLM | Classifies each candidate as `real`, `likely_test` or `example`, re-scores severity with a reason |
| Remediation | LLM | Groups findings into P0/P1/P2 actions with concrete steps and code fixes |
| Reporter | LLM | Writes the Markdown incident report and a 2-sentence executive summary |

## Guardrails
- **Secrets never reach the model.** LLMs only see masked values and redacted lines (tested: raw secrets never appear in any emitted event).
- **Structured outputs.** Every LLM call uses a Gemini response schema; results are validated, enums clamped and finding IDs checked, so agents cannot invent findings.
- **Failure handling.** Per-call timeout, exponential backoff with jitter on 429/5xx, model fallback chain, and a deterministic fallback for every LLM step. A run always completes with a report.
- **Abuse limits.** Repo size cap (25 MB), file caps, per-IP rate limit.

## Run locally
```bash
echo "GEMINI_API_KEY=your-key" > .env   # free key from aistudio.google.com
npm run dev                             # http://localhost:3000
npm test                                # 7 tests, no network or API key needed
```
Node 20+, zero npm dependencies.

## Deploy
Vercel: import the repo, set `GEMINI_API_KEY`, deploy. `api/run.js` is the streaming function, `public/` the UI.

## License
MIT
