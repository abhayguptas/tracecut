import { execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { runNightShiftSweep } from '../src/agents/crew.js';
import type { TracecutConfig } from '../src/config.js';
import { createLogger } from '../src/logger.js';
import { CheckpointStore } from '../src/state/checkpoint.js';
import {
  createAuditFixtureJson,
  createCommonSweepDeps,
  createSubagentResult,
  createSweepPaths,
  createTestAlert,
  createTestConfig,
  createTestReachability,
  initGitRepo,
  spawnCrashChild,
} from './helpers/fixtures.js';

const CREW_DIST_URL = new URL('../dist/agents/crew.js', import.meta.url).href;
const LOGGER_DIST_URL = new URL('../dist/logger.js', import.meta.url).href;

describe('3-Point Pull-the-Plug Crash Drill', () => {
  let tempDir: string;
  let repoDir: string;
  let config: TracecutConfig;

  beforeEach(() => {
    tempDir = mkdtempSync(join(tmpdir(), 'tracecut-drill-'));
    repoDir = join(tempDir, 'repo');
    initGitRepo(repoDir, {
      packageJson: {
        name: 'drill-repo',
        type: 'module',
        main: 'src/index.ts',
        dependencies: { pkg4: '^1.0.0', pkg5: '^1.0.0' },
      },
      files: {
        'src/index.ts': ["import 'pkg4';", "import 'pkg5';", 'export const ready = true;'].join('\n'),
      },
    });
    config = createTestConfig(repoDir, {
      targetRepoGithub: 'acme/drill-repo',
      sonarToken: 'test-token',
      sonarProjectKey: 'acme_drill',
    });
  });

  afterEach(() => {
    rmSync(tempDir, { recursive: true, force: true });
  });

  it('Kill #1 (Mid-Trace SIGKILL): kills after 3 of 5 alerts and resumes at alert 4 while skipping 1-3', async () => {
    const paths = createSweepPaths(tempDir);
    const auditJson = createAuditFixtureJson({
      pkg1: { severity: 'low', via: [{ source: 1, title: 'Alert 1', severity: 'low' }] },
      pkg2: { severity: 'low', via: [{ source: 2, title: 'Alert 2', severity: 'low' }] },
      pkg3: { severity: 'low', via: [{ source: 3, title: 'Alert 3', severity: 'low' }] },
      pkg4: { severity: 'high', via: [{ source: 4, title: 'Alert 4', severity: 'high' }] },
      pkg5: { severity: 'high', via: [{ source: 5, title: 'Alert 5', severity: 'high' }] },
    });

    const killedRun = spawnCrashChild({
      baseDir: tempDir,
      scriptName: 'kill1-child.mjs',
      crewDistUrl: CREW_DIST_URL,
      loggerDistUrl: LOGGER_DIST_URL,
      config,
      paths,
      auditJson,
      extraDepsCode: "  onAlertTraced: (_id, count) => { if (count === 3) process.kill(process.pid, 'SIGKILL'); },",
    });
    expect(killedRun.signal).toBe('SIGKILL');

    const tracedIdsOnResume: string[] = [];
    const logger = createLogger({ logFilePath: paths.logPath, jsonlFilePath: paths.jsonlPath, echoToConsole: false });
    const summary = await runNightShiftSweep(
      config,
      createCommonSweepDeps(paths, logger, {
        npmAuditOptions: { runCommand: async () => ({ stdout: auditJson, stderr: '', exitCode: 1 }) },
        onAlertTraced: (id) => { tracedIdsOnResume.push(id); },
        tirionOptions: {
          sessionStorePath: paths.sessionStorePath,
          npmInstallRunner: async () => ({ stdout: '', stderr: '', exitCode: 0 }),
          tirionExecutor: async (input) => {
            writeFileSync(join(input.worktreePath, 'src', 'index.ts'), 'export const safe = true;\n');
            writeFileSync(join(input.worktreePath, 'src', 'index.test.ts'), 'export const tested = true;\n');
            return createSubagentResult(input.worktreePath, {
              id: 's-ok',
              stdout: JSON.stringify({ summary: 'patched' }),
            });
          },
        },
      }),
      { resume: true },
    );

    expect(summary.crashRecoveryCount).toBe(1);
    expect(tracedIdsOnResume).toEqual(['npm:pkg4:4', 'npm:pkg5:5']);

    const logText = readFileSync(paths.logPath, 'utf8');
    expect(logText).toContain('system | process restarted — resuming from scout_sonarqube');
    expect(logText).toContain('Skipping already-traced alert from checkpoint {"alertId":"npm:pkg1:1"');
    expect(logText).toContain('Skipping already-traced alert from checkpoint {"alertId":"npm:pkg2:2"');
    expect(logText).toContain('Skipping already-traced alert from checkpoint {"alertId":"npm:pkg3:3"');
  }, 15_000);

  it('Kill #2 (Mid-Tirion Worktree SIGKILL): prunes locked stale worktree and retries without git lock errors', async () => {
    const paths = createSweepPaths(tempDir);
    const singleAudit = createAuditFixtureJson({
      pkg4: { severity: 'high', via: [{ source: 4, title: 'Alert 4', severity: 'high' }] },
    });

    const killedRun = spawnCrashChild({
      baseDir: tempDir,
      scriptName: 'kill2-child.mjs',
      crewDistUrl: CREW_DIST_URL,
      loggerDistUrl: LOGGER_DIST_URL,
      config,
      paths,
      auditJson: singleAudit,
      extraDepsCode: [
        '  tirionOptions: {',
        `    sessionStorePath: ${JSON.stringify(paths.sessionStorePath)},`,
        '    npmInstallRunner: async () => ({ stdout: "", stderr: "", exitCode: 0 }),',
        '    tirionExecutor: async (input) => {',
        "      writeFileSync(join(input.worktreePath, 'src', 'partial.ts'), '// interrupted mid-edit');",
        "      process.kill(process.pid, 'SIGKILL');",
        '    },',
        '  },',
      ].join('\n'),
    });
    expect(killedRun.signal).toBe('SIGKILL');
    expect(existsSync(join(repoDir, '.worktrees', 'fix-npm-pkg4-4'))).toBe(true);

    execFileSync('git', ['worktree', 'lock', join(repoDir, '.worktrees', 'fix-npm-pkg4-4')], { cwd: repoDir });

    const logger = createLogger({ logFilePath: paths.logPath, jsonlFilePath: paths.jsonlPath, echoToConsole: false });
    const summary = await runNightShiftSweep(
      config,
      createCommonSweepDeps(paths, logger, {
        npmAuditOptions: { runCommand: async () => ({ stdout: singleAudit, stderr: '', exitCode: 1 }) },
        tirionOptions: {
          sessionStorePath: paths.sessionStorePath,
          npmInstallRunner: async () => ({ stdout: '', stderr: '', exitCode: 0 }),
          tirionExecutor: async (input) => {
            writeFileSync(join(input.worktreePath, 'src', 'index.ts'), 'export const clean = true;\n');
            writeFileSync(join(input.worktreePath, 'src', 'index.test.ts'), 'export const t = true;\n');
            return createSubagentResult(input.worktreePath, {
              id: 's-retry',
              stdout: JSON.stringify({ summary: 'Clean patch after recovery' }),
            });
          },
        },
      }),
      { resume: true },
    );

    expect(summary.crashRecoveryCount).toBe(1);
    expect(summary.totals.verified).toBe(1);
    expect(existsSync(join(repoDir, '.worktrees', 'fix-npm-pkg4-4'))).toBe(false);
    expect(readFileSync(paths.logPath, 'utf8')).toContain('Pruned orphaned worktrees after crash recovery');
  }, 15_000);

  it('Kill #3 (Post-Push / Pre-Checkpoint): catches existing PR via gh pr list and never opens a duplicate', async () => {
    const paths = createSweepPaths(tempDir);
    const alert = createTestAlert({
      id: 'npm:pkg4:4',
      source: 'npm_audit',
      title: 'Alert 4',
      description: 'Reachable pkg4',
      packageName: 'pkg4',
      cweIds: ['CWE-1321'],
    });

    const ckpt = new CheckpointStore(paths.statePath);
    ckpt.loadOrCreate({ runId: 'run-kill3', targetRepoPath: repoDir, targetRepoGithub: config.targetRepoGithub });
    ckpt.registerDiscoveredAlerts([alert]);
    ckpt.markStepCompleted('scout_sonarqube');
    ckpt.transitionAlert(alert.id, 'reachable', {
      reachability: createTestReachability(alert.id, {
        reason: 'Reachable',
        callChain: [{ filePath: 'src/index.ts', symbolName: 'import(pkg4)', line: 1 }],
        proofPath: ['src/index.ts', 'pkg:pkg4 (line 1)'],
      }),
    });
    ckpt.markStepCompleted('trace_reachability');
    ckpt.transitionAlert(alert.id, 'patching');
    ckpt.transitionAlert(alert.id, 'verified');
    ckpt.markStepCompleted('verify_gate');

    let ghCreateCalls = 0;
    const logger = createLogger({ logFilePath: paths.logPath, jsonlFilePath: paths.jsonlPath, echoToConsole: false });
    const summary = await runNightShiftSweep(
      { ...config, openPrs: true },
      createCommonSweepDeps(paths, logger, {
        verifyOptions: {
          execCommand: async (cmd, args) => {
            if (cmd === 'gh' && args[1] === 'list') {
              return { stdout: JSON.stringify([{ number: 88, url: 'https://github.com/acme/drill-repo/pull/88' }]), stderr: '', exitCode: 0 };
            }
            if (cmd === 'gh' && args[1] === 'create') ghCreateCalls += 1;
            return { stdout: '', stderr: '', exitCode: 0 };
          },
        },
      }),
      { resume: true },
    );

    expect(ghCreateCalls).toBe(0);
    expect(summary.totals.prOpened).toBe(1);
    expect(summary.items[0]?.prUrl).toBe('https://github.com/acme/drill-repo/pull/88');
    expect(readFileSync(paths.logPath, 'utf8')).toContain('Existing PR already open for branch; skipping duplicate creation');
  });
});
