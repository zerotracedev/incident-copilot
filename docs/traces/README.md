# Agent traces

`demo-shop.ndjson` is the full event stream of one real run against
[incident-demo-shop](https://github.com/zerotracedev/incident-demo-shop), recorded on 2026-12-30 with
`node scripts/trace.mjs https://github.com/zerotracedev/incident-demo-shop docs/traces/demo-shop.ndjson`.

One JSON object per line, in the order the UI receives them:

| type | what it is |
|---|---|
| `trace` | one step of one agent: `agent`, `phase` (`start`, `tool` or `done`; `retry` and `fallback` when the model is rate-limited or unavailable), `msg`, `t` (ms since start) |
| `evidence` | redacted findings, history facts and dependency advisories |
| `triage` | the Investigator's verdict for every finding, with its reasoning |
| `plan` | the Remediation agent's prioritised actions |
| `patch` | the Fixer's unified diff (removed lines redacted) and the Verifier's numbers |
| `report` | the Reporter's incident report (markdown) |
| `done` | total run time |

Raw secret values never appear: they stay in the server-side vault, and any raw value that shows up in model text (for example a verdict reason quoting a key) is masked before the event is sent. The test suite checks both.
