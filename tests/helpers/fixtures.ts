import type { SubagentRunResult } from '@future-agi/omega-core';
import { execFileSync, spawnSync } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import type { CrewDependencies } from '../../src/agents/crew.js';
import type { TracecutConfig } from '../../src/config.js';
import { createLogger, type LoggerOptions, type NightShiftLogger } from '../../src/logger.js';
import { CheckpointStore } from '../../src/state/checkpoint.js';
import type { ReachabilityResult, SecurityAlert } from '../../src/types.js';

export function createTestConfig(
  targetRepoPath: string,
  overrides: Partial<TracecutConfig> = {},
): TracecutConfig {
  return {
    targetRepoPath,
    targetRepoGithub: 'acme/demo',
    sonarToken: 'tok',
    sonarProjectKey: 'acme_demo',
    sonarOrg: 'acme',
    runIntervalMinutes: 30,
    maxTirionRetries: 1,
    maxPatchesPerSweep: 2,
    openPrs: false,
    ...overrides,
  };
}

export function createTestLogger(
  baseDir: string,
  options: Partial<LoggerOptions> = {},
): NightShiftLogger {
  return createLogger({
    logFilePath: join(baseDir, 'runs', 'night-shift.log'),
    jsonlFilePath: join(baseDir, 'runs', 'night-shift.jsonl'),
    echoToConsole: false,
    ...options,
  });
}

export function createTestAlert(overrides: Partial<SecurityAlert> = {}): SecurityAlert {
  return {
    id: 'sonar:typescript:S3649:src/index.ts:1',
    source: 'sonarqube',
    severity: 'high',
    title: 'SQL injection risk',
    description: 'Unsanitized query',
    filePath: 'src/index.ts',
    line: 1,
    ruleKey: 'typescript:S3649',
    cweIds: ['CWE-89'],
    discoveredAt: '2026-12-17T18:00:00.000Z',
    ...overrides,
  };
}

export function createTestReachability(
  alertId: string,
  overrides: Partial<ReachabilityResult> = {},
): ReachabilityResult {
  return {
    alertId,
    reachable: true,
    confidence: 'deterministic',
    reason: 'Reachable from entry',
    entrypoints: [{ filePath: 'src/index.ts', symbolName: '<module-init>', line: 1 }],
    callChain: [{ filePath: 'src/index.ts', symbolName: '<module-init>', line: 1 }],
    proofPath: ['src/index.ts:1 (<module-init>)'],
    analyzedFilesCount: 1,
    analyzedAt: '2026-12-17T18:01:00.000Z',
    ...overrides,
  };
}

export function setupPatchingCheckpoint(
  baseDir: string,
  repoPath: string,
  entries: readonly { alert: SecurityAlert; reachability: ReachabilityResult }[],
  repoGithub = 'acme/demo',
): CheckpointStore {
  const checkpoint = new CheckpointStore(join(baseDir, 'state', 'run-state.json'));
  checkpoint.loadOrCreate({ targetRepoPath: repoPath, targetRepoGithub: repoGithub });
  checkpoint.registerDiscoveredAlerts(entries.map((entry) => entry.alert));
  for (const { alert, reachability } of entries) {
    checkpoint.transitionAlert(alert.id, 'reachable', { reachability });
    checkpoint.transitionAlert(alert.id, 'patching');
  }
  return checkpoint;
}

export function createSubagentResult(
  worktreePath: string,
  overrides: Partial<SubagentRunResult> = {},
): SubagentRunResult {
  return {
    id: 's1',
    profileId: 'p',
    profileName: 'tirion',
    runtime: 'code-agent',
    status: 'succeeded',
    command: 'tirion',
    args: [],
    cwd: worktreePath,
    startedAt: '',
    endedAt: '',
    durationMs: 5,
    exitCode: 0,
    stdout: JSON.stringify({ summary: 'Patch applied' }),
    stderr: '',
    timedOut: false,
    cancelled: false,
    timeoutMs: 300_000,
    summary: 'ok',
    evidence: {
      commandLine: [],
      sandboxMode: 'local',
      taskPreview: '',
      stdoutPreview: '',
      stderrPreview: '',
      stdoutBytes: 0,
      stderrBytes: 0,
    },
    ...overrides,
  };
}

const GIT_BIN = existsSync('/usr/bin/git') ? '/usr/bin/git' : '/opt/homebrew/bin/git';
const SAFE_GIT_ENV: NodeJS.ProcessEnv = {
  ...process.env,
  PATH: '/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin',
};

export function initGitRepo(
  repoDir: string,
  options: {
    readonly files?: Readonly<Record<string, string>>;
    readonly packageJson?: Readonly<Record<string, unknown>>;
  } = {},
): void {
  mkdirSync(join(repoDir, 'src'), { recursive: true });
  if (options.packageJson) {
    writeFileSync(join(repoDir, 'package.json'), JSON.stringify(options.packageJson), 'utf8');
  }
  const files = options.files ?? { 'src/index.ts': 'export const ok = true;\n' };
  for (const [relPath, content] of Object.entries(files)) {
    writeFileSync(join(repoDir, relPath), content, 'utf8');
  }
  const gitSteps: readonly (readonly string[])[] = [
    ['init', '-b', 'main'],
    ['config', 'user.email', 'test@tracecut.dev'],
    ['config', 'user.name', 'Tracecut Test'],
    ['add', '-A'],
    ['commit', '-m', 'init'],
  ];
  for (const args of gitSteps) {
    execFileSync(GIT_BIN, [...args], { cwd: repoDir, env: SAFE_GIT_ENV });
  }
}

export function createFakeTirionBinary(
  binDir: string,
  countFile: string,
  options: {
    readonly argvFile?: string;
    readonly summary?: string;
  } = {},
): string {
  mkdirSync(binDir, { recursive: true });
  const fakeTirion = join(binDir, 'tirion');
  const lines = [
    '#!/usr/bin/env node',
    "const fs = require('node:fs');",
    "const path = require('node:path');",
    `const countFile = ${JSON.stringify(countFile)};`,
    ...(options.argvFile
      ? [`fs.writeFileSync(${JSON.stringify(options.argvFile)}, JSON.stringify(process.argv.slice(2)), 'utf8');`]
      : []),
    "const prev = fs.existsSync(countFile) ? Number(fs.readFileSync(countFile, 'utf8')) : 0;",
    'const next = prev + 1;',
    "fs.writeFileSync(countFile, String(next), 'utf8');",
    'if (next === 1) {',
    "  process.stderr.write('transient retry error\\n');",
    '  process.exit(1);',
    '}',
    "fs.writeFileSync(path.join(process.cwd(), 'src', 'index.ts'), 'export const safe = true;\\n', 'utf8');",
    "fs.writeFileSync(path.join(process.cwd(), 'src', 'index.test.ts'), 'export const tested = true;\\n', 'utf8');",
    `process.stdout.write(JSON.stringify({ summary: ${JSON.stringify(options.summary ?? 'Patched via Tirion')} }));`,
  ];
  writeFileSync(fakeTirion, lines.join('\n'), 'utf8');
  chmodSync(fakeTirion, 0o755);
  return fakeTirion;
}

export function createAuditFixtureJson(
  vulnerabilities: Readonly<
    Record<
      string,
      {
        readonly severity: string;
        readonly via: readonly {
          readonly source: number;
          readonly title: string;
          readonly severity: string;
          readonly cwe?: readonly string[];
        }[];
        readonly range?: string;
      }
    >
  >,
): string {
  const mapped: Record<string, unknown> = {};
  for (const [name, info] of Object.entries(vulnerabilities)) {
    mapped[name] = {
      name,
      severity: info.severity,
      isDirect: true,
      via: info.via.map((v) => ({
        source: v.source,
        name,
        title: v.title,
        severity: v.severity,
        ...(v.cwe ? { cwe: v.cwe } : {}),
      })),
      ...(info.range ? { range: info.range } : {}),
    };
  }
  return JSON.stringify({ auditReportVersion: 2, vulnerabilities: mapped });
}

export interface SweepTestPaths {
  readonly statePath: string;
  readonly workflowPath: string;
  readonly memoryPath: string;
  readonly sessionStorePath: string;
  readonly logPath: string;
  readonly jsonlPath: string;
  readonly htmlReportPath: string;
  readonly markdownReportPath: string;
}

export function createSweepPaths(baseDir: string): SweepTestPaths {
  return {
    statePath: join(baseDir, 'state', 'run-state.json'),
    workflowPath: join(baseDir, 'state', 'omega-workflows.json'),
    memoryPath: join(baseDir, 'state', 'omega-memory.json'),
    sessionStorePath: join(baseDir, 'state', 'sessions.json'),
    logPath: join(baseDir, 'runs', 'night-shift.log'),
    jsonlPath: join(baseDir, 'runs', 'night-shift.jsonl'),
    htmlReportPath: join(baseDir, 'runs', 'morning-report.html'),
    markdownReportPath: join(baseDir, 'runs', 'morning-report.md'),
  };
}

export function createEmptySonarFetch(): (url: string) => Promise<Response> {
  return async () =>
    new Response(
      JSON.stringify({ paging: { pageIndex: 1, pageSize: 100, total: 0 }, issues: [], hotspots: [] }),
      { status: 200 },
    );
}

export function createCommonSweepDeps(
  paths: SweepTestPaths,
  logger: NightShiftLogger,
  overrides: Partial<CrewDependencies> = {},
): CrewDependencies {
  return {
    stateFilePath: paths.statePath,
    workflowStorePath: paths.workflowPath,
    memoryStorePath: paths.memoryPath,
    logger,
    sonarOptions: { fetchFn: createEmptySonarFetch() },
    verifyOptions: { execCommand: async () => ({ stdout: 'ok', stderr: '', exitCode: 0 }) },
    morningReportOptions: {
      htmlOutputPath: paths.htmlReportPath,
      markdownOutputPath: paths.markdownReportPath,
      jsonlLogPath: paths.jsonlPath,
    },
    ...overrides,
  };
}

export function spawnCrashChild(params: {
  readonly baseDir: string;
  readonly scriptName: string;
  readonly crewDistUrl: string;
  readonly loggerDistUrl: string;
  readonly config: TracecutConfig;
  readonly paths: SweepTestPaths;
  readonly auditJson: string;
  readonly extraDepsCode: string;
}) {
  const scriptPath = join(params.baseDir, params.scriptName);
  const scriptSource = [
    `import { writeFileSync } from 'node:fs';`,
    `import { join } from 'node:path';`,
    `import { runNightShiftSweep } from ${JSON.stringify(params.crewDistUrl)};`,
    `import { createLogger } from ${JSON.stringify(params.loggerDistUrl)};`,
    `const config = ${JSON.stringify(params.config)};`,
    `const logger = createLogger({ logFilePath: ${JSON.stringify(params.paths.logPath)}, jsonlFilePath: ${JSON.stringify(params.paths.jsonlPath)}, echoToConsole: false });`,
    'await runNightShiftSweep(config, {',
    `  stateFilePath: ${JSON.stringify(params.paths.statePath)},`,
    `  workflowStorePath: ${JSON.stringify(params.paths.workflowPath)},`,
    `  memoryStorePath: ${JSON.stringify(params.paths.memoryPath)},`,
    '  logger,',
    `  npmAuditOptions: { runCommand: async () => ({ stdout: ${JSON.stringify(params.auditJson)}, stderr: '', exitCode: 1 }) },`,
    "  sonarOptions: { fetchFn: async () => new Response(JSON.stringify({ paging: { pageIndex: 1, pageSize: 100, total: 0 }, issues: [], hotspots: [] }), { status: 200 }) },",
    params.extraDepsCode,
    '});',
  ].join('\n');
  writeFileSync(scriptPath, scriptSource);
  return spawnSync(process.execPath, [scriptPath], { cwd: resolve(process.cwd()) });
}
