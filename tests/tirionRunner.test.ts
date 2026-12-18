import { execFileSync } from 'node:child_process';
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import type { TracecutConfig } from '../src/config.js';
import {
  buildTirionFixPrompt,
  cleanupOrphanedWorktrees,
  createTirionSupervisor,
  runTirionPatch,
} from '../src/workers/tirionRunner.js';
import {
  createFakeTirionBinary,
  createSubagentResult,
  createTestAlert,
  createTestConfig,
  createTestLogger,
  createTestReachability,
  initGitRepo,
  setupPatchingCheckpoint,
} from './helpers/fixtures.js';

describe('tirionRunner', () => {
  let tempDir: string;
  let repoDir: string;
  let config: TracecutConfig;

  beforeEach(() => {
    tempDir = mkdtempSync(join(tmpdir(), 'tracecut-tirion-'));
    repoDir = join(tempDir, 'repo');
    initGitRepo(repoDir);
    config = createTestConfig(repoDir);
  });

  afterEach(() => {
    rmSync(tempDir, { recursive: true, force: true });
  });

  it('creates an isolated worktree, retries once on failure, and commits the patch + regression test', async () => {
    const alert = createTestAlert();
    const reachability = createTestReachability(alert.id);
    const checkpoint = setupPatchingCheckpoint(tempDir, repoDir, [{ alert, reachability }]);
    const logger = createTestLogger(tempDir);

    let calls = 0;
    const outcome = await runTirionPatch(config, alert, reachability, checkpoint, logger, {
      sessionStorePath: join(tempDir, 'state', 'sessions.json'),
      tirionExecutor: async (input) => {
        calls += 1;
        expect(input.prompt).toContain('minimal, safe security fix');
        if (calls === 1) {
          return createSubagentResult(input.worktreePath, {
            id: 's1',
            status: 'failed',
            exitCode: 1,
            stdout: '',
            stderr: 'Transient failure',
            summary: 'failed',
          });
        }
        writeFileSync(join(input.worktreePath, 'src', 'index.ts'), 'export const safe = true;\n', 'utf8');
        writeFileSync(join(input.worktreePath, 'src', 'index.test.ts'), 'export const tested = true;\n', 'utf8');
        return createSubagentResult(input.worktreePath, {
          id: 's2',
          stdout: JSON.stringify({ summary: 'Parameterized query and added regression test' }),
        });
      },
    });

    expect(calls).toBe(2);
    expect(outcome.succeeded).toBe(true);
    expect(outcome.commitSha).toBeTruthy();
    expect(outcome.attempts).toHaveLength(2);
    expect(outcome.attempts[1]?.regressionTestAdded).toBe(true);
    expect(existsSync(outcome.worktreePath)).toBe(true);
  });

  it('cleans up worktree on retry exhaustion and cleans orphaned worktrees on recovery', async () => {
    const alert = createTestAlert();
    const reachability = createTestReachability(alert.id);
    expect(buildTirionFixPrompt(alert, reachability)).toContain(alert.id);

    const checkpoint = setupPatchingCheckpoint(tempDir, repoDir, [{ alert, reachability }]);
    const logger = createTestLogger(tempDir);

    const outcome = await runTirionPatch(config, alert, reachability, checkpoint, logger, {
      tirionExecutor: async (input) =>
        createSubagentResult(input.worktreePath, {
          id: 's-fail',
          status: 'failed',
          exitCode: 1,
          stdout: '',
          stderr: 'Always fails',
          summary: 'fail',
        }),
    });

    expect(outcome.succeeded).toBe(false);
    expect(existsSync(outcome.worktreePath)).toBe(false);

    mkdirSync(join(repoDir, '.worktrees', 'fix-orphan'), { recursive: true });
    const removed = await cleanupOrphanedWorktrees(repoDir);
    expect(removed).toHaveLength(1);
    expect(existsSync(join(repoDir, '.worktrees', 'fix-orphan'))).toBe(false);
  });

  it('reuses a single SubagentSupervisor across retries and disposes it between standalone calls', async () => {
    const binDir = join(tempDir, 'bin');
    const countFile = join(tempDir, 'calls.txt');
    const argvFile = join(tempDir, 'argv.json');
    createFakeTirionBinary(binDir, countFile, {
      argvFile,
      summary: 'Patched via SubagentSupervisor',
    });

    const alert1 = createTestAlert();
    const alert2 = createTestAlert({ id: 'sonar:typescript:S3649:src/index.ts:2', line: 2 });
    const reach1 = createTestReachability(alert1.id);
    const reach2 = createTestReachability(alert2.id);

    const checkpoint = setupPatchingCheckpoint(tempDir, repoDir, [
      { alert: alert1, reachability: reach1 },
      { alert: alert2, reachability: reach2 },
    ]);
    const logger = createTestLogger(tempDir);
    const sessionStorePath = join(tempDir, 'state', 'sessions.json');
    const prevPath = process.env.PATH ?? '';
    process.env.PATH = `${binDir}:${prevPath}`;

    try {
      const outcome1 = await runTirionPatch(config, alert1, reach1, checkpoint, logger, { sessionStorePath });
      const outcome2 = await runTirionPatch(config, alert2, reach2, checkpoint, logger, { sessionStorePath });

      expect(outcome1.succeeded).toBe(true);
      expect(outcome1.attempts).toHaveLength(2);
      expect(outcome2.succeeded).toBe(true);
      expect(outcome2.attempts).toHaveLength(1);
      expect(Number(readFileSync(countFile, 'utf8'))).toBe(3);

      const passedArgs = JSON.parse(readFileSync(argvFile, 'utf8')) as string[];
      const modeIdx = passedArgs.indexOf('--prompt-permission-mode');
      expect(modeIdx).toBeGreaterThanOrEqual(0);
      expect(passedArgs[modeIdx + 1]).toBe('auto-approve-ask');

      createTirionSupervisor(sessionStorePath).dispose();
    } finally {
      process.env.PATH = prevPath;
    }
  });

  it('pre-hydrates worktree node_modules via npm install for npm alerts and symlink for Sonar alerts', async () => {
    writeFileSync(join(repoDir, 'package.json'), JSON.stringify({ name: 'demo', version: '1.0.0' }), 'utf8');
    execFileSync('git', ['add', 'package.json'], { cwd: repoDir });
    execFileSync('git', ['commit', '-m', 'add package.json'], { cwd: repoDir });

    const npmAlert = createTestAlert({
      id: 'npm:lodash:1001',
      source: 'npm_audit',
      title: 'Proto pollution',
      description: 'lodash vuln',
      packageName: 'lodash',
      cweIds: ['CWE-1321'],
    });
    const npmReach = createTestReachability(npmAlert.id);
    const sonarAlert = createTestAlert();
    const sonarReach = createTestReachability(sonarAlert.id);
    const checkpoint = setupPatchingCheckpoint(tempDir, repoDir, [
      { alert: npmAlert, reachability: npmReach },
      { alert: sonarAlert, reachability: sonarReach },
    ]);
    const logger = createTestLogger(tempDir);

    const installedPaths: string[] = [];
    const npmOutcome = await runTirionPatch(config, npmAlert, npmReach, checkpoint, logger, {
      npmInstallRunner: async (cwd) => {
        installedPaths.push(cwd);
        mkdirSync(join(cwd, 'node_modules'), { recursive: true });
        return { stdout: 'added 1 package', stderr: '', exitCode: 0 };
      },
      tirionExecutor: async (input) => {
        expect(existsSync(join(input.worktreePath, 'node_modules'))).toBe(true);
        writeFileSync(join(input.worktreePath, 'src', 'index.ts'), 'export const safe = true;\n', 'utf8');
        return createSubagentResult(input.worktreePath, { id: 's-npm' });
      },
    });
    expect(npmOutcome.succeeded).toBe(true);
    expect(installedPaths).toEqual([npmOutcome.worktreePath]);

    mkdirSync(join(repoDir, 'node_modules', 'fake-pkg'), { recursive: true });
    let sonarNpmInstallCalls = 0;
    const sonarOutcome = await runTirionPatch(config, sonarAlert, sonarReach, checkpoint, logger, {
      npmInstallRunner: async () => {
        sonarNpmInstallCalls += 1;
        return { stdout: '', stderr: '', exitCode: 0 };
      },
      tirionExecutor: async (input) => {
        const nmPath = join(input.worktreePath, 'node_modules');
        expect(existsSync(nmPath)).toBe(true);
        expect(lstatSync(nmPath).isSymbolicLink()).toBe(true);
        writeFileSync(join(input.worktreePath, 'src', 'index.ts'), 'export const sonarFixed = true;\n', 'utf8');
        return createSubagentResult(input.worktreePath, { id: 's-sonar' });
      },
    });
    expect(sonarOutcome.succeeded).toBe(true);
    expect(sonarNpmInstallCalls).toBe(0);
  });
});
