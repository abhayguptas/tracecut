import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import type { TracecutConfig } from '../src/config.js';
import { createLogger } from '../src/logger.js';
import { CheckpointStore } from '../src/state/checkpoint.js';
import type { ReachabilityResult, SecurityAlert } from '../src/types.js';
import {
  buildTirionFixPrompt,
  cleanupOrphanedWorktrees,
  runTirionPatch,
} from '../src/workers/tirionRunner.js';

function initGitRepo(dir: string): void {
  execFileSync('git', ['init', '-b', 'main'], { cwd: dir });
  execFileSync('git', ['config', 'user.email', 'test@tracecut.dev'], { cwd: dir });
  execFileSync('git', ['config', 'user.name', 'Tracecut Test'], { cwd: dir });
  mkdirSync(join(dir, 'src'), { recursive: true });
  writeFileSync(join(dir, 'src', 'index.ts'), 'export const ok = true;\n', 'utf8');
  execFileSync('git', ['add', '-A'], { cwd: dir });
  execFileSync('git', ['commit', '-m', 'init'], { cwd: dir });
}

function makeAlert(): SecurityAlert {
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
  };
}

function makeReachability(alertId: string): ReachabilityResult {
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
  };
}

describe('tirionRunner', () => {
  let tempDir: string;
  let repoDir: string;
  let config: TracecutConfig;

  beforeEach(() => {
    tempDir = mkdtempSync(join(tmpdir(), 'tracecut-tirion-'));
    repoDir = join(tempDir, 'repo');
    mkdirSync(repoDir, { recursive: true });
    initGitRepo(repoDir);
    config = {
      targetRepoPath: repoDir,
      targetRepoGithub: 'acme/demo',
      sonarToken: 'tok',
      sonarProjectKey: 'acme_demo',
      sonarOrg: 'acme',
      runIntervalMinutes: 30,
      maxTirionRetries: 1,
      openPrs: false,
    };
  });

  afterEach(() => {
    rmSync(tempDir, { recursive: true, force: true });
  });

  it('creates an isolated worktree, retries once on failure, and commits the patch + regression test', async () => {
    const alert = makeAlert();
    const reachability = makeReachability(alert.id);
    const checkpoint = new CheckpointStore(join(tempDir, 'state', 'run-state.json'));
    checkpoint.loadOrCreate({ targetRepoPath: repoDir, targetRepoGithub: 'acme/demo' });
    checkpoint.registerDiscoveredAlerts([alert]);
    checkpoint.transitionAlert(alert.id, 'reachable', { reachability });
    checkpoint.transitionAlert(alert.id, 'patching');

    const logger = createLogger({
      logFilePath: join(tempDir, 'runs', 'night-shift.log'),
      jsonlFilePath: join(tempDir, 'runs', 'night-shift.jsonl'),
    });

    let calls = 0;
    const outcome = await runTirionPatch(config, alert, reachability, checkpoint, logger, {
      sessionStorePath: join(tempDir, 'state', 'sessions.json'),
      tirionExecutor: async (input) => {
        calls += 1;
        expect(input.prompt).toContain('minimal, safe security fix');
        if (calls === 1) {
          return {
            id: 's1', profileId: 'p', profileName: 'tirion', runtime: 'code-agent',
            status: 'failed', command: 'tirion', args: [], cwd: input.worktreePath,
            startedAt: '', endedAt: '', durationMs: 10, exitCode: 1,
            stdout: '', stderr: 'Transient failure', timedOut: false, cancelled: false,
            timeoutMs: 300000, summary: 'failed',
            evidence: { commandLine: [], sandboxMode: 'local', taskPreview: '', stdoutPreview: '', stderrPreview: '', stdoutBytes: 0, stderrBytes: 0 },
          };
        }
        writeFileSync(join(input.worktreePath, 'src', 'index.ts'), 'export const safe = true;\n', 'utf8');
        writeFileSync(join(input.worktreePath, 'src', 'index.test.ts'), 'export const tested = true;\n', 'utf8');
        return {
          id: 's2', profileId: 'p', profileName: 'tirion', runtime: 'code-agent',
          status: 'succeeded', command: 'tirion', args: [], cwd: input.worktreePath,
          startedAt: '', endedAt: '', durationMs: 10, exitCode: 0,
          stdout: JSON.stringify({ summary: 'Parameterized query and added regression test' }),
          stderr: '', timedOut: false, cancelled: false, timeoutMs: 300000, summary: 'ok',
          evidence: { commandLine: [], sandboxMode: 'local', taskPreview: '', stdoutPreview: '', stderrPreview: '', stdoutBytes: 0, stderrBytes: 0 },
        };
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
    const alert = makeAlert();
    const reachability = makeReachability(alert.id);
    const prompt = buildTirionFixPrompt(alert, reachability);
    expect(prompt).toContain(alert.id);

    const checkpoint = new CheckpointStore(join(tempDir, 'state', 'run-state.json'));
    checkpoint.loadOrCreate({ targetRepoPath: repoDir, targetRepoGithub: 'acme/demo' });
    checkpoint.registerDiscoveredAlerts([alert]);
    checkpoint.transitionAlert(alert.id, 'reachable', { reachability });
    checkpoint.transitionAlert(alert.id, 'patching');

    const logger = createLogger({
      logFilePath: join(tempDir, 'runs', 'night-shift.log'),
      jsonlFilePath: join(tempDir, 'runs', 'night-shift.jsonl'),
    });

    const outcome = await runTirionPatch(config, alert, reachability, checkpoint, logger, {
      tirionExecutor: async (input) => ({
        id: 's-fail', profileId: 'p', profileName: 'tirion', runtime: 'code-agent',
        status: 'failed', command: 'tirion', args: [], cwd: input.worktreePath,
        startedAt: '', endedAt: '', durationMs: 5, exitCode: 1,
        stdout: '', stderr: 'Always fails', timedOut: false, cancelled: false,
        timeoutMs: 300000, summary: 'fail',
        evidence: { commandLine: [], sandboxMode: 'local', taskPreview: '', stdoutPreview: '', stderrPreview: '', stdoutBytes: 0, stderrBytes: 0 },
      }),
    });

    expect(outcome.succeeded).toBe(false);
    expect(existsSync(outcome.worktreePath)).toBe(false);

    // Simulate orphaned worktree from crash
    mkdirSync(join(repoDir, '.worktrees', 'fix-orphan'), { recursive: true });
    const removed = await cleanupOrphanedWorktrees(repoDir);
    expect(removed).toHaveLength(1);
    expect(existsSync(join(repoDir, '.worktrees', 'fix-orphan'))).toBe(false);
  });
});
