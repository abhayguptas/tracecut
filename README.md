<div align="center">

<img src="assets/logo.svg" alt="Tracecut" width="80" height="80" />

# Tracecut

**An overnight security worker that only fixes alerts your app can actually reach.**

[![Node 22.18+](https://img.shields.io/badge/Node-%3E%3D22.18.0-1C1917?style=flat-square&labelColor=F4EFE6)](package.json)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.8-1B4332?style=flat-square&labelColor=F4EFE6)](tsconfig.json)
[![Future AGI Omega](https://img.shields.io/badge/Omega-1.5-1B4332?style=flat-square&labelColor=F4EFE6)](package.json)
[![Tests](https://img.shields.io/badge/Tests-33%20passing-1B4332?style=flat-square&labelColor=F4EFE6)](tests)
[![License: MIT](https://img.shields.io/badge/License-MIT-57534E?style=flat-square&labelColor=F4EFE6)](LICENSE)

[How it works](#how-it-works) · [Architecture](#architecture) · [Crash recovery](#crash-recovery) · [Quickstart](#quickstart) · [Limitations](#what-it-does-not-do)

</div>

---

Security scanners are loud. Most alerts in a Node or TypeScript repo come from a `devDependency`, a file nobody imports, or a helper function nothing calls. Blindly asking an AI to patch all of them wastes time and creates noisy PRs nobody wants to review.

**Tracecut** flips the order. Deterministic code checks which alerts are actually reachable from your app's entry points first. Only the reachable ones go to `tirion --prompt` inside a clean Git worktree. Everything is checked against your test suite and SonarQube Cloud before a PR is opened—and if anything looks wrong, Tracecut stops and tells you why in the morning report.

> **Core rule:** Deterministic code decides (`reachability.ts`, `npm test`, SonarQube Quality Gate). AI agents do the patching and explain what happened.

---

## How it works

![How Tracecut separates real risk from scanner noise](assets/triage-flow-chart.svg)

1. **Scout**: Runs `npm audit --json` on your local repo and pulls open issues and security hotspots from SonarQube Cloud.
2. **Trace**: Uses the TypeScript Compiler API (`ts.createProgram`) to trace imports and function calls starting from your entry files (`src/index.*`, `src/app.*`, `src/server.*`, or `package.json` `main`/`exports`). Type-only imports and dead files are ignored.
3. **Patch**: Only alerts with a proven path from an entry point are handed to `tirion --prompt` inside `.worktrees/fix-<id>`, asking for the smallest safe fix plus a regression test.
4. **Verify**: Runs `npm test`, re-checks reachability or the npm advisory, and checks SonarQube's Quality Gate. If everything passes and `OPEN_PRS=true`, it checks `gh pr list` first so it never opens a duplicate PR.
5. **Report**: Writes `runs/morning-report.html` and `runs/morning-report.md` summarizing what was silenced, what was fixed, and what failed verification.

---

## Architecture

![How an overnight run moves through the crew](assets/architecture.svg)

| Agent | What it owns | Code |
| --- | --- | --- |
| **ScoutAgent** | Runs `npm audit` and SonarQube Cloud queries; skips IDs already in state | [npmAudit.ts](src/scout/npmAudit.ts), [sonarClient.ts](src/scout/sonarClient.ts) |
| **TracerAgent** | Builds the AST call graph and saves per-alert reachability proofs | [graphBuilder.ts](src/tracer/graphBuilder.ts), [reachability.ts](src/tracer/reachability.ts) |
| **PatcherAgent** | Runs `tirion --prompt` in isolated worktrees with bounded retries | [tirionRunner.ts](src/workers/tirionRunner.ts) |
| **GatekeeperAgent** | Runs tests and SonarQube gate, opens PRs or logs refusals, writes the report | [verifier.ts](src/gate/verifier.ts), [morningReport.ts](src/report/morningReport.ts) |

---

## Crash recovery

![3-Point Pull-the-Plug Crash Drill](assets/crash-drill-timeline.svg)

Long overnight runs get interrupted. Every state change writes to a temporary file, calls `fsync`, and atomically renames over `state/run-state.json`. Every step also appends to `runs/night-shift.log` and `runs/night-shift.jsonl`.

You can test crash recovery in under a minute:

```bash
# Start a sweep and kill it mid-run
npm start -- --once &
PID=$!
sleep 3
kill -9 $PID

# Resume from the last saved checkpoint
npm start -- --once --resume
```

When it comes back up, Tracecut logs `system | process restarted — resuming from <step>`, cleans up any leftover or locked `.worktrees/` directories, skips alerts it already finished, and checks `gh pr list` so a crash after `git push` never creates a second PR.

---

## Quickstart

**Requirements:** Node.js `22.18+`, `git`, `tirion`, and `gh` (if opening PRs).

```bash
# 1. Install dependencies and compile
npm install && npm run build

# 2. Add your repo path and SonarQube Cloud credentials
cp .env.example .env

# 3. Run the unit and crash-drill tests
npm test

# 4. Run a single sweep (or drop --once to loop every RUN_INTERVAL_MINUTES)
npm start -- --once

# 5. Open runs/morning-report.html in your browser
```

<details>
<summary>Environment variables (<code>.env.example</code>)</summary>

| Variable | Required | What it does |
| --- | --- | --- |
| `TARGET_REPO_PATH` | Yes | Local path to the repository you want Tracecut to audit |
| `TARGET_REPO_GITHUB` | Yes | GitHub slug in `owner/repo` format |
| `SONAR_TOKEN` | Yes | SonarQube Cloud API token |
| `SONAR_PROJECT_KEY` | Yes | SonarQube Cloud project key |
| `SONAR_ORG` | Yes | SonarQube Cloud organization key |
| `RUN_INTERVAL_MINUTES` | Yes | Wait time between sweeps when running continuously |
| `MAX_TIRION_RETRIES` | Yes | Number of retries if a Tirion patch attempt fails |
| `MAX_PATCHES_PER_SWEEP` | No | Max prioritized patch tasks attempted per sweep (default `2`) |
| `OPEN_PRS` | Yes | `true` to push branches and open PRs, `false` to verify locally only |
| `WEBHOOK_URL` | No | Slack or Discord webhook URL to post the morning summary |

</details>

---

## What it does not do

- **It refuses broken fixes.** If `npm test` fails, `tirion` runs out of retries, or the Quality Gate returns `ERROR`, Tracecut drops the worktree, marks the alert `refused`, and prints the exact failure reason in the morning report.
- **Static analysis has blind spots.** The tracer reads `.ts`, `.tsx`, `.mts`, `.cts`, `.js`, `.jsx`, `.mjs`, and `.cjs` files with the TypeScript compiler. Dynamic `require(variable)`, `eval()`, reflection, and non-JS/TS services are outside what it can prove statically.
- **SonarQube Cloud timing.** SonarCloud's Quality Gate API checks the analyzed state of the project on SonarCloud unless your CI also analyzes newly pushed fix branches.

---

## Built with & license

- **Orchestration & memory:** [Future AGI Omega](https://github.com/future-agi/omega) (`@future-agi/omega-core`, `@future-agi/omega-sdk`, `@future-agi/omega-memory`)
- **Patch worker & coding agent:** Tirion (`tirion --prompt`)
- **Static analysis & verification:** TypeScript Compiler API, `npm audit`, SonarQube Cloud, GitHub CLI (`gh`), Zod, Vitest
- **Development disclosure:** Core architecture and agent runtime built with Tirion and Omega; Antigravity was used sparingly for minor bug fixes, code cleanup, and UI polish.
- **License:** [MIT](LICENSE)
