import { execFileSync, spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { runNightShiftSweep } from '../src/agents/crew.js';
import type { TracecutConfig } from '../src/config.js';
import { createLogger } from '../src/logger.js';
import { CheckpointStore } from '../src/state/checkpoint.js';
import type { SecurityAlert } from '../src/types.js';

const CREW_DIST_URL = new URL('../dist/agents/crew.js', import.meta.url).href;
const LOGGER_DIST_URL = new URL('../dist/logger.js', import.meta.url).href;

function initTempGitRepo(repoDir: string): void {
  mkdirSync(join(repoDir, 'src'), { recursive: true });
  writeFileSync(
    join(repoDir, 'package.json'),
    JSON.stringify({
      name: 'drill-repo',
      type: 'module',
      main: 'src/index.ts',
      dependencies: { pkg4: '^1.0.0', pkg5: '^1.0.0' },
    }),
  );
  writeFileSync(
    join(repoDir, 'src', 'index.ts'),
    [
      "import 'pkg4';",
      "import 'pkg5';",
      'export const ready = true;',
    ].join('\n'),
  );
  execFileSync('git', ['init', '-b', 'main'], { cwd: repoDir });
  execFileSync('git', ['config', 'user.email', 'drill@tracecut.dev'], { cwd: repoDir });
  execFileSync('git', ['config', 'user.name', 'Tracecut Drill'], { cwd: repoDir });
  execFileSync('git', ['add', '-A'], { cwd: repoDir });
  execFileSync('git', ['commit', '-m', 'init'], { cwd: repoDir });
}

function makeFiveAlertsAuditJson(): string {
  return JSON.stringify({
    auditReportVersion: 2,
    vulnerabilities: {
      pkg1: { name: 'pkg1', severity: 'low', isDirect: true, via: [{ source: 1, name: 'pkg1', title: 'Alert 1', severity: 'low' }] },
      pkg2: { name: 'pkg2', severity: 'low', isDirect: true, via: [{ source: 2, name: 'pkg2', title: 'Alert 2', severity: 'low' }] },
      pkg3: { name: 'pkg3', severity: 'low', isDirect: true, via: [{ source: 3, name: 'pkg3', title: 'Alert 3', severity: 'low' }] },
      pkg4: { name: 'pkg4', severity: 'high', isDirect: true, via: [{ source: 4, name: 'pkg4', title: 'Alert 4', severity: 'high' }] },
      pkg5: { name: 'pkg5', severity: 'high', isDirect: true, via: [{ source: 5, name: 'pkg5', title: 'Alert 5', severity: 'high' }] },
    },
  });
}

describe('3-Point Pull-the-Plug Crash Drill', () => {
  let tempDir: string;
  let repoDir: string;
  let config: TracecutConfig;

  beforeEach(() => {
    tempDir = mkdtempSync(join(tmpdir(), 'tracecut-drill-'));
    repoDir = join(tempDir, 'repo');
    initTempGitRepo(repoDir);
    config = {
      targetRepoPath: repoDir,
      targetRepoGithub: 'acme/drill-repo',
      sonarToken: 'test-token',
      sonarProjectKey: 'acme_drill',
      sonarOrg: 'acme',
      runIntervalMinutes: 30,
      maxTirionRetries: 1,
      maxPatchesPerSweep: 2,
      openPrs: false,
    };
  });

  afterEach(() => {
    rmSync(tempDir, { recursive: true, force: true });
  });

  it('Kill #1 (Mid-Trace SIGKILL): kills after 3 of 5 alerts and resumes at alert 4 while skipping 1-3', async () => {
    const statePath = join(tempDir, 'state', 'run-state.json');
    const workflowPath = join(tempDir, 'state', 'omega-workflows.json');
    const memoryPath = join(tempDir, 'state', 'omega-memory.json');
    const logPath = join(tempDir, 'runs', 'night-shift.log');
    const jsonlPath = join(tempDir, 'runs', 'night-shift.jsonl');
    const auditJson = makeFiveAlertsAuditJson();

    const scriptPath = join(tempDir, 'kill1-child.mjs');
    writeFileSync(
      scriptPath,
      [
        `import { runNightShiftSweep } from ${JSON.stringify(CREW_DIST_URL)};`,
        `import { createLogger } from ${JSON.stringify(LOGGER_DIST_URL)};`,
        `const config = ${JSON.stringify(config)};`,
        `const logger = createLogger({ logFilePath: ${JSON.stringify(logPath)}, jsonlFilePath: ${JSON.stringify(jsonlPath)} });`,
        'await runNightShiftSweep(config, {',
        `  stateFilePath: ${JSON.stringify(statePath)},`,
        `  workflowStorePath: ${JSON.stringify(workflowPath)},`,
        `  memoryStorePath: ${JSON.stringify(memoryPath)},`,
        '  logger,',
        `  npmAuditOptions: { runCommand: async () => ({ stdout: ${JSON.stringify(auditJson)}, stderr: '', exitCode: 1 }) },`,
        "  sonarOptions: { fetchFn: async () => new Response(JSON.stringify({ paging: { pageIndex: 1, pageSize: 100, total: 0 }, issues: [], hotspots: [] }), { status: 200 }) },",
        "  onAlertTraced: (_id, count) => { if (count === 3) process.kill(process.pid, 'SIGKILL'); },",
        '});',
      ].join('\n'),
    );

    const killedRun = spawnSync(process.execPath, [scriptPath], { cwd: resolve(process.cwd()) });
    expect(killedRun.signal).toBe('SIGKILL');

    const tracedIdsOnResume: string[] = [];
    const logger = createLogger({ logFilePath: logPath, jsonlFilePath: jsonlPath });
    const summary = await runNightShiftSweep(
      config,
      {
        stateFilePath: statePath,
        workflowStorePath: workflowPath,
        memoryStorePath: memoryPath,
        logger,
        npmAuditOptions: { runCommand: async () => ({ stdout: auditJson, stderr: '', exitCode: 1 }) },
        sonarOptions: {
          fetchFn: async () => new Response(JSON.stringify({ paging: { pageIndex: 1, pageSize: 100, total: 0 }, issues: [], hotspots: [] }), { status: 200 }),
        },
        onAlertTraced: (id) => {
          tracedIdsOnResume.push(id);
        },
        tirionOptions: {
          sessionStorePath: join(tempDir, 'state', 'sessions.json'),
          npmInstallRunner: async () => ({ stdout: '', stderr: '', exitCode: 0 }),
          tirionExecutor: async (input) => {
            writeFileSync(join(input.worktreePath, 'src', 'index.ts'), 'export const safe = true;\n');
            writeFileSync(join(input.worktreePath, 'src', 'index.test.ts'), 'export const tested = true;\n');
            return {
              id: 's-ok', profileId: 'p', profileName: 'tirion', runtime: 'code-agent',
              status: 'succeeded', command: 'tirion', args: [], cwd: input.worktreePath,
              startedAt: '', endedAt: '', durationMs: 5, exitCode: 0,
              stdout: JSON.stringify({ summary: 'patched' }), stderr: '',
              timedOut: false, cancelled: false, timeoutMs: 300000, summary: 'ok',
              evidence: { commandLine: [], sandboxMode: 'local', taskPreview: '', stdoutPreview: '', stderrPreview: '', stdoutBytes: 0, stderrBytes: 0 },
            };
          },
        },
        verifyOptions: { execCommand: async () => ({ stdout: 'ok', stderr: '', exitCode: 0 }) },
        morningReportOptions: {
          htmlOutputPath: join(tempDir, 'runs', 'morning-report.html'),
          markdownOutputPath: join(tempDir, 'runs', 'morning-report.md'),
          jsonlLogPath: jsonlPath,
        },
      },
      { resume: true },
    );

    expect(summary.crashRecoveryCount).toBe(1);
    expect(tracedIdsOnResume).toEqual(['npm:pkg4:4', 'npm:pkg5:5']);

    const logText = readFileSync(logPath, 'utf8');
    expect(logText).toContain('system | process restarted — resuming from scout_sonarqube');
    expect(logText).toContain('Skipping already-traced alert from checkpoint {"alertId":"npm:pkg1:1"');
    expect(logText).toContain('Skipping already-traced alert from checkpoint {"alertId":"npm:pkg2:2"');
    expect(logText).toContain('Skipping already-traced alert from checkpoint {"alertId":"npm:pkg3:3"');
  }, 15_000);

  it('Kill #2 (Mid-Tirion Worktree SIGKILL): prunes locked stale worktree and retries without git lock errors', async () => {
    const statePath = join(tempDir, 'state', 'run-state.json');
    const workflowPath = join(tempDir, 'state', 'omega-workflows.json');
    const memoryPath = join(tempDir, 'state', 'omega-memory.json');
    const logPath = join(tempDir, 'runs', 'night-shift.log');
    const jsonlPath = join(tempDir, 'runs', 'night-shift.jsonl');
    const singleAudit = JSON.stringify({
      auditReportVersion: 2,
      vulnerabilities: {
        pkg4: { name: 'pkg4', severity: 'high', isDirect: true, via: [{ source: 4, name: 'pkg4', title: 'Alert 4', severity: 'high' }] },
      },
    });

    const scriptPath = join(tempDir, 'kill2-child.mjs');
    writeFileSync(
      scriptPath,
      [
        `import { writeFileSync } from 'node:fs';`,
        `import { join } from 'node:path';`,
        `import { runNightShiftSweep } from ${JSON.stringify(CREW_DIST_URL)};`,
        `import { createLogger } from ${JSON.stringify(LOGGER_DIST_URL)};`,
        `const config = ${JSON.stringify(config)};`,
        `const logger = createLogger({ logFilePath: ${JSON.stringify(logPath)}, jsonlFilePath: ${JSON.stringify(jsonlPath)} });`,
        'await runNightShiftSweep(config, {',
        `  stateFilePath: ${JSON.stringify(statePath)},`,
        `  workflowStorePath: ${JSON.stringify(workflowPath)},`,
        `  memoryStorePath: ${JSON.stringify(memoryPath)},`,
        '  logger,',
        `  npmAuditOptions: { runCommand: async () => ({ stdout: ${JSON.stringify(singleAudit)}, stderr: '', exitCode: 1 }) },`,
        "  sonarOptions: { fetchFn: async () => new Response(JSON.stringify({ paging: { pageIndex: 1, pageSize: 100, total: 0 }, issues: [], hotspots: [] }), { status: 200 }) },",
        '  tirionOptions: {',
        `    sessionStorePath: ${JSON.stringify(join(tempDir, 'state', 'sessions.json'))},`,
        '    npmInstallRunner: async () => ({ stdout: "", stderr: "", exitCode: 0 }),',
        '    tirionExecutor: async (input) => {',
        "      writeFileSync(join(input.worktreePath, 'src', 'partial.ts'), '// interrupted mid-edit');",
        "      process.kill(process.pid, 'SIGKILL');",
        '    },',
        '  },',
        '});',
      ].join('\n'),
    );

    const killedRun = spawnSync(process.execPath, [scriptPath], { cwd: resolve(process.cwd()) });
    expect(killedRun.signal).toBe('SIGKILL');
    expect(existsSync(join(repoDir, '.worktrees', 'fix-npm-pkg4-4'))).toBe(true);

    // Simulate a locked worktree state as well
    execFileSync('git', ['worktree', 'lock', join(repoDir, '.worktrees', 'fix-npm-pkg4-4')], { cwd: repoDir });

    const logger = createLogger({ logFilePath: logPath, jsonlFilePath: jsonlPath });
    const summary = await runNightShiftSweep(
      config,
      {
        stateFilePath: statePath,
        workflowStorePath: workflowPath,
        memoryStorePath: memoryPath,
        logger,
        npmAuditOptions: { runCommand: async () => ({ stdout: singleAudit, stderr: '', exitCode: 1 }) },
        sonarOptions: {
          fetchFn: async () => new Response(JSON.stringify({ paging: { pageIndex: 1, pageSize: 100, total: 0 }, issues: [], hotspots: [] }), { status: 200 }),
        },
        tirionOptions: {
          sessionStorePath: join(tempDir, 'state', 'sessions.json'),
          npmInstallRunner: async () => ({ stdout: '', stderr: '', exitCode: 0 }),
          tirionExecutor: async (input) => {
            writeFileSync(join(input.worktreePath, 'src', 'index.ts'), 'export const clean = true;\n');
            writeFileSync(join(input.worktreePath, 'src', 'index.test.ts'), 'export const t = true;\n');
            return {
              id: 's-retry', profileId: 'p', profileName: 'tirion', runtime: 'code-agent',
              status: 'succeeded', command: 'tirion', args: [], cwd: input.worktreePath,
              startedAt: '', endedAt: '', durationMs: 5, exitCode: 0,
              stdout: JSON.stringify({ summary: 'Clean patch after recovery' }), stderr: '',
              timedOut: false, cancelled: false, timeoutMs: 300000, summary: 'ok',
              evidence: { commandLine: [], sandboxMode: 'local', taskPreview: '', stdoutPreview: '', stderrPreview: '', stdoutBytes: 0, stderrBytes: 0 },
            };
          },
        },
        verifyOptions: { execCommand: async () => ({ stdout: 'ok', stderr: '', exitCode: 0 }) },
        morningReportOptions: {
          htmlOutputPath: join(tempDir, 'runs', 'morning-report.html'),
          markdownOutputPath: join(tempDir, 'runs', 'morning-report.md'),
          jsonlLogPath: jsonlPath,
        },
      },
      { resume: true },
    );

    expect(summary.crashRecoveryCount).toBe(1);
    expect(summary.totals.verified).toBe(1);
    expect(existsSync(join(repoDir, '.worktrees', 'fix-npm-pkg4-4'))).toBe(false);
    expect(readFileSync(logPath, 'utf8')).toContain('Pruned orphaned worktrees after crash recovery');
  }, 15_000);

  it('Kill #3 (Post-Push / Pre-Checkpoint): catches existing PR via gh pr list and never opens a duplicate', async () => {
    const statePath = join(tempDir, 'state', 'run-state.json');
    const workflowPath = join(tempDir, 'state', 'omega-workflows.json');
    const memoryPath = join(tempDir, 'state', 'omega-memory.json');
    const logPath = join(tempDir, 'runs', 'night-shift.log');
    const jsonlPath = join(tempDir, 'runs', 'night-shift.jsonl');

    const alert: SecurityAlert = {
      id: 'npm:pkg4:4',
      source: 'npm_audit',
      severity: 'high',
      title: 'Alert 4',
      description: 'Reachable pkg4',
      packageName: 'pkg4',
      cweIds: ['CWE-1321'],
      discoveredAt: '2026-12-17T18:00:00.000Z',
    };

    const ckpt = new CheckpointStore(statePath);
    ckpt.loadOrCreate({ runId: 'run-kill3', targetRepoPath: repoDir, targetRepoGithub: config.targetRepoGithub });
    ckpt.registerDiscoveredAlerts([alert]);
    ckpt.markStepCompleted('scout_sonarqube');
    ckpt.transitionAlert(alert.id, 'reachable', {
      reachability: {
        alertId: alert.id,
        reachable: true,
        confidence: 'deterministic',
        reason: 'Reachable',
        entrypoints: [{ filePath: 'src/index.ts', symbolName: '<module-init>', line: 1 }],
        callChain: [{ filePath: 'src/index.ts', symbolName: 'import(pkg4)', line: 1 }],
        proofPath: ['src/index.ts', 'pkg:pkg4 (line 1)'],
        analyzedFilesCount: 1,
        analyzedAt: '2026-12-17T18:01:00.000Z',
      },
    });
    ckpt.markStepCompleted('trace_reachability');
    ckpt.transitionAlert(alert.id, 'patching');
    ckpt.transitionAlert(alert.id, 'verified');
    ckpt.markStepCompleted('verify_gate');

    let ghCreateCalls = 0;
    const logger = createLogger({ logFilePath: logPath, jsonlFilePath: jsonlPath });
    const summary = await runNightShiftSweep(
      { ...config, openPrs: true },
      {
        stateFilePath: statePath,
        workflowStorePath: workflowPath,
        memoryStorePath: memoryPath,
        logger,
        verifyOptions: {
          execCommand: async (cmd, args) => {
            if (cmd === 'gh' && args[1] === 'list') {
              return { stdout: JSON.stringify([{ number: 88, url: 'https://github.com/acme/drill-repo/pull/88' }]), stderr: '', exitCode: 0 };
            }
            if (cmd === 'gh' && args[1] === 'create') {
              ghCreateCalls += 1;
            }
            return { stdout: '', stderr: '', exitCode: 0 };
          },
        },
        morningReportOptions: {
          htmlOutputPath: join(tempDir, 'runs', 'morning-report.html'),
          markdownOutputPath: join(tempDir, 'runs', 'morning-report.md'),
          jsonlLogPath: jsonlPath,
        },
      },
      { resume: true },
    );

    expect(ghCreateCalls).toBe(0);
    expect(summary.totals.prOpened).toBe(1);
    expect(summary.items[0]?.prUrl).toBe('https://github.com/acme/drill-repo/pull/88');
    expect(readFileSync(logPath, 'utf8')).toContain('Existing PR already open for branch; skipping duplicate creation');
  });
});
