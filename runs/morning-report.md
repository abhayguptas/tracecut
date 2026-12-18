# Tracecut Morning Report

> **103 alerts scanned -> 61 proven reachable -> 1 patched & SonarQube-verified -> 1 refused for human review**

- **Repository**: `abhayguptas/microservice-boilerplate` (`/Users/abhayporwals/Desktop/nighthack/untitled-folder/microservice-boilerplate`)
- **Run ID**: `10d555e3-cfe3-4298-ab33-71e059073c5e`
- **Shift Window**: `2026-12-18T16:49:16.985Z` -> `2026-12-18T17:07:48.157Z`
- **Crash Recoveries**: 0 (last step: `completed`)
- **Noise Reduction**: 41%

## Shift Timeline
- `2026-12-18T16:45:03.148Z` `[INFO]` (cli): Tracecut sweep finished
- `2026-12-18T16:49:22.753Z` `[INFO]` (crew): ScoutAgent completed npm audit
- `2026-12-18T16:49:23.493Z` `[INFO]` (crew): ScoutAgent completed SonarQube scan
- `2026-12-18T16:49:24.511Z` `[INFO]` (tracer): TracerAgent analyzed 103 alert(s) — 61 reachable, 42 silenced
- `2026-12-18T16:49:24.517Z` `[INFO]` (crew): TracerAgent completed reachability analysis
- `2026-12-18T16:49:24.605Z` `[INFO]` (crew): Selected prioritized patch tasks for sweep
- `2026-12-18T16:49:24.679Z` `[INFO]` (patcher): Hydrating worktree node_modules with npm install --legacy-peer-deps
- `2026-12-18T16:49:26.867Z` `[INFO]` (patcher): Starting Tirion patch attempt
- `2026-12-18T16:50:46.179Z` `[WARN]` (patcher): Tirion patch attempt failed
- `2026-12-18T16:50:46.181Z` `[INFO]` (patcher): Starting Tirion patch attempt
- `2026-12-18T16:51:20.204Z` `[INFO]` (patcher): Hydrating worktree node_modules with npm install --legacy-peer-deps
- `2026-12-18T16:51:22.574Z` `[INFO]` (patcher): Starting Tirion patch attempt
- `2026-12-18T16:54:10.292Z` `[INFO]` (gatekeeper): Existing PR already open for branch; skipping duplicate creation
- `2026-12-18T16:54:10.302Z` `[INFO]` (gatekeeper): Opened verified security PR
- `2026-12-18T16:54:17.509Z` `[WARN]` (gatekeeper): Alert patch refused by deterministic gate
- `2026-12-18T16:54:18.655Z` `[INFO]` (cli): Tracecut sweep finished

## Verified Fixes & Pull Requests
| Alert ID | Severity | Status | PR / Branch | Proof Path |
| --- | --- | --- | --- | --- |
| `sonar:typescript:S5689:src/app.ts:8` | low | pr_opened | [PR](https://github.com/abhayguptas/microservice-boilerplate/pull/1) | `src/app.ts:1 (<module-init>)` |

## Honest Confessions / Needs Your Coffee
### Refused for Human Review
- **`npm:proxy-addr:1241210`** (critical, 1 attempt(s)): Advisory npm:proxy-addr:1241210 is still reported by npm audit and remains reachable.

### Unreachable Noise Safely Silenced
- **`npm:@babel/core:1123528`** (low): Package "@babel/core" is not imported directly or transitively by any reachable application code.
- **`npm:@babel/helpers:1104001`** (medium): Package "@babel/helpers" is not imported directly or transitively by any reachable application code.
- **`npm:@babel/traverse:1117420`** (critical): Package "@babel/traverse" is not imported directly or transitively by any reachable application code.
- **`npm:@tootallnate/once:1119438`** (low): Package "@tootallnate/once" is not imported directly or transitively by any reachable application code.
- **`npm:ajv:1113714`** (medium): Package "ajv" is not imported directly or transitively by any reachable application code.
- **`npm:ajv:1113715`** (medium): Package "ajv" is not imported directly or transitively by any reachable application code.
- **`npm:braces:1098094`** (high): Package "braces" is not imported directly or transitively by any reachable application code.
- **`npm:browserslist:1153171`** (high): Package "browserslist" is not imported directly or transitively by any reachable application code.
- **`npm:browserslist:1153172`** (high): Package "browserslist" is not imported directly or transitively by any reachable application code.
- **`npm:cookiejar:1102457`** (medium): Package "cookiejar" is not imported directly or transitively by any reachable application code.
- **`npm:cross-spawn:1104664`** (high): Package "cross-spawn" is not imported directly or transitively by any reachable application code.
- **`npm:cross-spawn:1250823`** (critical): Package "cross-spawn" is not imported directly or transitively by any reachable application code.
- **`npm:cross-spawn:1251581`** (high): Package "cross-spawn" is not imported directly or transitively by any reachable application code.
- **`npm:diff:1112704`** (low): Package "diff" is not imported directly or transitively by any reachable application code.
- **`npm:flatted:1114526`** (high): Package "flatted" is not imported directly or transitively by any reachable application code.
- **`npm:flatted:1241196`** (high): Package "flatted" is not imported directly or transitively by any reachable application code.
- **`npm:form-data:1109539`** (critical): Package "form-data" is not imported directly or transitively by any reachable application code.
- **`npm:form-data:1109540`** (critical): Package "form-data" is not imported directly or transitively by any reachable application code.
- **`npm:form-data:1120744`** (high): Package "form-data" is not imported directly or transitively by any reachable application code.
- **`npm:form-data:1120745`** (high): Package "form-data" is not imported directly or transitively by any reachable application code.
- **`npm:got:1088948`** (medium): Package "got" is not imported directly or transitively by any reachable application code.
- **`npm:http-cache-semantics:1102456`** (high): Package "http-cache-semantics" is not imported directly or transitively by any reachable application code.
- **`npm:json5:1096543`** (high): Package "json5" is not imported directly or transitively by any reachable application code.
- **`npm:json5:1096544`** (high): Package "json5" is not imported directly or transitively by any reachable application code.
- **`npm:lodash:1115806`** (high): Package "lodash" is not imported directly or transitively by any reachable application code.
- **`npm:lodash:1244531`** (medium): Package "lodash" is not imported directly or transitively by any reachable application code.
- **`npm:micromatch:1098681`** (medium): Package "micromatch" is not imported directly or transitively by any reachable application code.
- **`npm:picomatch:1115549`** (medium): Package "picomatch" is not imported directly or transitively by any reachable application code.
- **`npm:picomatch:1115552`** (high): Package "picomatch" is not imported directly or transitively by any reachable application code.
- **`npm:tough-cookie:1097682`** (medium): Package "tough-cookie" is not imported directly or transitively by any reachable application code.
- **`npm:word-wrap:1102444`** (medium): Package "word-wrap" is not imported directly or transitively by any reachable application code.
- **`npm:ws:1118729`** (high): Package "ws" is not imported directly or transitively by any reachable application code.
- **`npm:ws:1123260`** (high): Package "ws" is not imported directly or transitively by any reachable application code.
- **`npm:ws:1251031`** (high): Package "ws" is not imported directly or transitively by any reachable application code.
- **`sonar:docker:S6471:Dockerfile:15`** (low): Flagged file "Dockerfile" is not part of reachable application source files.
- **`sonar:docker:S6505:Dockerfile:17`** (medium): Flagged file "Dockerfile" is not part of reachable application source files.
- **`sonar:docker:S6505:Dockerfile:8`** (medium): Flagged file "Dockerfile" is not part of reachable application source files.
- **`sonar:docker:S8543:Dockerfile:8`** (medium): Flagged file "Dockerfile" is not part of reachable application source files.
- **`sonar:githubactions:S6505:.github/workflows/ci.yml:20`** (medium): Flagged file ".github/workflows/ci.yml" is not part of reachable application source files.
- **`sonar:githubactions:S7637:.github/workflows/cd.yml:20`** (medium): Flagged file ".github/workflows/cd.yml" is not part of reachable application source files.
- **`sonar:typescript:S8780:src/controllers/AuthController/AuthController.test.ts:51`** (high): Flagged file "src/controllers/AuthController/AuthController.test.ts" is not part of reachable application source files.
- **`sonar:typescript:S8780:src/services/AuthService/AuthService.test.ts:40`** (high): Flagged file "src/services/AuthService/AuthService.test.ts" is not part of reachable application source files.

## What Tracecut Still Gets Wrong
- Dynamic `require(variable)`, `eval()`, and reflection-based imports cannot be resolved statically by the TypeScript Compiler API.
- Reachability analysis currently targets TypeScript/JavaScript source graphs; polyglot monorepos (Python/Go/Rust services) are outside tracer scope.
- SonarQube Cloud server-side Quality Gate checks inspect the project branch state unless CI analysis runs on newly pushed fix branches.
- Transitive npm advisories inside dynamically loaded plugins may appear unreachable if never statically imported from detected entry points.
