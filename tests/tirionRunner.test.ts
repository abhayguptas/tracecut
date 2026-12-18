import { execFileSync } from 'node:child_process';
import { chmodSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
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
  createTirionSupervisor,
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
      maxPatchesPerSweep: 2,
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

  it('reuses a single SubagentSupervisor across retries and disposes it between standalone calls', async () => {
    const binDir = join(tempDir, 'bin');
    mkdirSync(binDir, { recursive: true });
    const countFile = join(tempDir, 'calls.txt');
    const argvFile = join(tempDir, 'argv.json');
    const fakeTirion = join(binDir, 'tirion');
    writeFileSync(
      fakeTirion,
      [
        '#!/usr/bin/env node',
        "const fs = require('node:fs');",
        "const path = require('node:path');",
        `const countFile = ${JSON.stringify(countFile)};`,
        `fs.writeFileSync(${JSON.stringify(argvFile)}, JSON.stringify(process.argv.slice(2)), 'utf8');`,
        "const prev = fs.existsSync(countFile) ? Number(fs.readFileSync(countFile, 'utf8')) : 0;",
        'const next = prev + 1;',
        "fs.writeFileSync(countFile, String(next), 'utf8');",
        'if (next === 1) {',
        "  process.stderr.write('transient retry error\\n');",
        '  process.exit(1);',
        '}',
        "fs.writeFileSync(path.join(process.cwd(), 'src', 'index.ts'), 'export const safe = true;\\n', 'utf8');",
        "fs.writeFileSync(path.join(process.cwd(), 'src', 'index.test.ts'), 'export const tested = true;\\n', 'utf8');",
        "process.stdout.write(JSON.stringify({ summary: 'Patched via SubagentSupervisor' }));",
      ].join('\n'),
      'utf8',
    );
    chmodSync(fakeTirion, 0o755);

    const alert1 = makeAlert();
    const alert2: SecurityAlert = {
      ...alert1,
      id: 'sonar:typescript:S3649:src/index.ts:2',
      line: 2,
    };
    const reach1 = makeReachability(alert1.id);
    const reach2 = makeReachability(alert2.id);

    const checkpoint = new CheckpointStore(join(tempDir, 'state', 'run-state.json'));
    checkpoint.loadOrCreate({ targetRepoPath: repoDir, targetRepoGithub: 'acme/demo' });
    checkpoint.registerDiscoveredAlerts([alert1, alert2]);
    checkpoint.transitionAlert(alert1.id, 'reachable', { reachability: reach1 });
    checkpoint.transitionAlert(alert1.id, 'patching');
    checkpoint.transitionAlert(alert2.id, 'reachable', { reachability: reach2 });
    checkpoint.transitionAlert(alert2.id, 'patching');

    const logger = createLogger({
      logFilePath: join(tempDir, 'runs', 'night-shift.log'),
      jsonlFilePath: join(tempDir, 'runs', 'night-shift.jsonl'),
    });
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

      const probe = createTirionSupervisor(sessionStorePath);
      probe.dispose();
    } finally {
      process.env.PATH = prevPath;
    }
  });

  it('pre-hydrates worktree node_modules via npm install for npm alerts and symlink for Sonar alerts', async () => {
    writeFileSync(
      join(repoDir, 'package.json'),
      JSON.stringify({ name: 'demo', version: '1.0.0' }),
      'utf8',
    );
    execFileSync('git', ['add', 'package.json'], { cwd: repoDir });
    execFileSync('git', ['commit', '-m', 'add package.json'], { cwd: repoDir });

    const npmAlert: SecurityAlert = {
      id: 'npm:lodash:1001',
      source: 'npm_audit',
      severity: 'high',
      title: 'Proto pollution',
      description: 'lodash vuln',
      packageName: 'lodash',
      cweIds: ['CWE-1321'],
      discoveredAt: '2026-12-17T18:00:00.000Z',
    };
    const npmReach = makeReachability(npmAlert.id);

    const checkpoint = new CheckpointStore(join(tempDir, 'state', 'run-state.json'));
    checkpoint.loadOrCreate({ targetRepoPath: repoDir, targetRepoGithub: 'acme/demo' });
    checkpoint.registerDiscoveredAlerts([npmAlert]);
    checkpoint.transitionAlert(npmAlert.id, 'reachable', { reachability: npmReach });
    checkpoint.transitionAlert(npmAlert.id, 'patching');

    const logger = createLogger({
      logFilePath: join(tempDir, 'runs', 'night-shift.log'),
      jsonlFilePath: join(tempDir, 'runs', 'night-shift.jsonl'),
      echoToConsole: false,
    });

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
        return {
          id: 's-npm', profileId: 'p', profileName: 'tirion', runtime: 'code-agent',
          status: 'succeeded', command: 'tirion', args: [], cwd: input.worktreePath,
          startedAt: '', endedAt: '', durationMs: 5, exitCode: 0,
          stdout: JSON.stringify({ summary: 'Updated package' }), stderr: '',
          timedOut: false, cancelled: false, timeoutMs: 300000, summary: 'ok',
          evidence: { commandLine: [], sandboxMode: 'local', taskPreview: '', stdoutPreview: '', stderrPreview: '', stdoutBytes: 0, stderrBytes: 0 },
        };
      },
    });
    expect(npmOutcome.succeeded).toBe(true);
    expect(installedPaths).toEqual([npmOutcome.worktreePath]);

    // Now populate repoDir/node_modules and run a Sonar alert -> should symlink without npmInstallRunner
    mkdirSync(join(repoDir, 'node_modules', 'fake-pkg'), { recursive: true });
    const sonarAlert = makeAlert();
    const sonarReach = makeReachability(sonarAlert.id);
    checkpoint.registerDiscoveredAlerts([sonarAlert]);
    checkpoint.transitionAlert(sonarAlert.id, 'reachable', { reachability: sonarReach });
    checkpoint.transitionAlert(sonarAlert.id, 'patching');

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
        return {
          id: 's-sonar', profileId: 'p', profileName: 'tirion', runtime: 'code-agent',
          status: 'succeeded', command: 'tirion', args: [], cwd: input.worktreePath,
          startedAt: '', endedAt: '', durationMs: 5, exitCode: 0,
          stdout: JSON.stringify({ summary: 'Fixed SQLi' }), stderr: '',
          timedOut: false, cancelled: false, timeoutMs: 300000, summary: 'ok',
          evidence: { commandLine: [], sandboxMode: 'local', taskPreview: '', stdoutPreview: '', stderrPreview: '', stdoutBytes: 0, stderrBytes: 0 },
        };
      },
    });
    expect(sonarOutcome.succeeded).toBe(true);
    expect(sonarNpmInstallCalls).toBe(0);
  });
});
