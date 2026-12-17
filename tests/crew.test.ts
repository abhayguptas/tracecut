import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { runNightShiftSweep } from '../src/agents/crew.js';
import type { TracecutConfig } from '../src/config.js';
import { createLogger } from '../src/logger.js';
import { CheckpointStore } from '../src/state/checkpoint.js';

function createTempTargetRepo(repoDir: string): void {
  mkdirSync(join(repoDir, 'src'), { recursive: true });
  writeFileSync(
    join(repoDir, 'package.json'),
    JSON.stringify({
      name: 'demo-target',
      type: 'module',
      main: 'src/index.ts',
      dependencies: { lodash: '^4.17.20' },
    }),
  );
  writeFileSync(
    join(repoDir, 'src', 'index.ts'),
    "import { merge } from 'lodash';\nexport const run = () => merge({}, { a: 1 });\nrun();\n",
  );
  writeFileSync(
    join(repoDir, 'src', 'dead.ts'),
    "import unusedPkg from 'dead-pkg';\nexport const dead = () => unusedPkg;\n",
  );

  execFileSync('git', ['init', '-b', 'main'], { cwd: repoDir });
  execFileSync('git', ['config', 'user.email', 'test@tracecut.dev'], { cwd: repoDir });
  execFileSync('git', ['config', 'user.name', 'Tracecut Test'], { cwd: repoDir });
  execFileSync('git', ['add', '-A'], { cwd: repoDir });
  execFileSync('git', ['commit', '-m', 'init'], { cwd: repoDir });
}

const AUDIT_FIXTURE = JSON.stringify({
  auditReportVersion: 2,
  vulnerabilities: {
    lodash: {
      name: 'lodash',
      severity: 'high',
      isDirect: true,
      via: [{ source: 1001, name: 'lodash', title: 'Proto pollution', severity: 'high', cwe: ['CWE-1321'] }],
      range: '<4.17.21',
    },
    'dead-pkg': {
      name: 'dead-pkg',
      severity: 'critical',
      isDirect: true,
      via: [{ source: 2002, name: 'dead-pkg', title: 'Dead pkg vuln', severity: 'critical', cwe: ['CWE-79'] }],
      range: '<1.0.0',
    },
  },
});

describe('Omega 4-agent crew', () => {
  let tempDir: string;
  let repoDir: string;
  let config: TracecutConfig;

  beforeEach(() => {
    tempDir = mkdtempSync(join(tmpdir(), 'tracecut-crew-'));
    repoDir = join(tempDir, 'target-repo');
    createTempTargetRepo(repoDir);
    config = {
      targetRepoPath: repoDir,
      targetRepoGithub: 'acme/demo-target',
      sonarToken: 'tok',
      sonarProjectKey: 'acme_demo-target',
      sonarOrg: 'acme',
      runIntervalMinutes: 30,
      maxTirionRetries: 1,
      openPrs: false,
    };
  });

  afterEach(() => {
    rmSync(tempDir, { recursive: true, force: true });
  });

  it('orchestrates Scout -> Tracer -> Patcher -> Gatekeeper and resumes cleanly after crash', async () => {
    const statePath = join(tempDir, 'state', 'run-state.json');
    const workflowPath = join(tempDir, 'state', 'omega-workflows.json');
    const memoryPath = join(tempDir, 'state', 'omega-memory.json');
    const logPath = join(tempDir, 'runs', 'night-shift.log');
    const jsonlPath = join(tempDir, 'runs', 'night-shift.jsonl');
    const logger = createLogger({ logFilePath: logPath, jsonlFilePath: jsonlPath });

    // Seed an interrupted run mid-patching with an orphaned worktree
    const preCrash = new CheckpointStore(statePath);
    preCrash.loadOrCreate({ runId: 'run-resumed-1', targetRepoPath: repoDir, targetRepoGithub: config.targetRepoGithub });
    preCrash.registerDiscoveredAlerts([
      {
        id: 'npm:dead-pkg:2002',
        source: 'npm_audit',
        severity: 'critical',
        title: 'Dead pkg vuln',
        description: 'dead',
        packageName: 'dead-pkg',
        cweIds: ['CWE-79'],
        discoveredAt: '2026-12-17T18:00:00.000Z',
      },
      {
        id: 'npm:lodash:1001',
        source: 'npm_audit',
        severity: 'high',
        title: 'Proto pollution',
        description: 'lodash',
        packageName: 'lodash',
        cweIds: ['CWE-1321'],
        discoveredAt: '2026-12-17T18:00:00.000Z',
      },
    ]);
    preCrash.markStepCompleted('scout_sonarqube');
    preCrash.transitionAlert('npm:dead-pkg:2002', 'unreachable');
    preCrash.transitionAlert('npm:lodash:1001', 'reachable', {
      reachability: {
        alertId: 'npm:lodash:1001',
        reachable: true,
        confidence: 'deterministic',
        reason: 'Reachable',
        entrypoints: [{ filePath: 'src/index.ts', symbolName: '<module-init>', line: 1 }],
        callChain: [{ filePath: 'src/index.ts', symbolName: 'import(lodash)', line: 1 }],
        proofPath: ['src/index.ts', 'pkg:lodash (line 1)'],
        analyzedFilesCount: 2,
        analyzedAt: '2026-12-17T18:01:00.000Z',
      },
    });
    preCrash.transitionAlert('npm:lodash:1001', 'patching');
    preCrash.markStepCompleted('trace_reachability');

    mkdirSync(join(repoDir, '.worktrees', 'fix-stale'), { recursive: true });

    let tirionCalledFor: string[] = [];
    const summary = await runNightShiftSweep(
      config,
      {
        stateFilePath: statePath,
        workflowStorePath: workflowPath,
        memoryStorePath: memoryPath,
        logger,
        npmAuditOptions: {
          runCommand: async () => ({ stdout: AUDIT_FIXTURE, stderr: '', exitCode: 1 }),
        },
        sonarOptions: {
          fetchFn: async () => new Response(JSON.stringify({ paging: { pageIndex: 1, pageSize: 100, total: 0 }, issues: [], hotspots: [] }), { status: 200 }),
        },
        tirionOptions: {
          sessionStorePath: join(tempDir, 'state', 'sessions.json'),
          tirionExecutor: async (input) => {
            tirionCalledFor.push(input.alertId);
            writeFileSync(join(input.worktreePath, 'src', 'index.ts'), 'export const safe = true;\n', 'utf8');
            writeFileSync(join(input.worktreePath, 'src', 'index.test.ts'), 'export const ok = true;\n', 'utf8');
            return {
              id: 's1', profileId: 'p', profileName: 'tirion', runtime: 'code-agent',
              status: 'succeeded', command: 'tirion', args: [], cwd: input.worktreePath,
              startedAt: '', endedAt: '', durationMs: 5, exitCode: 0,
              stdout: JSON.stringify({ summary: 'Removed lodash usage and added test' }),
              stderr: '', timedOut: false, cancelled: false, timeoutMs: 300000, summary: 'ok',
              evidence: { commandLine: [], sandboxMode: 'local', taskPreview: '', stdoutPreview: '', stderrPreview: '', stdoutBytes: 0, stderrBytes: 0 },
            };
          },
        },
        verifyOptions: {
          execCommand: async () => ({ stdout: '1 test passed', stderr: '', exitCode: 0 }),
        },
        morningReportOptions: {
          htmlOutputPath: join(tempDir, 'runs', 'morning-report.html'),
          markdownOutputPath: join(tempDir, 'runs', 'morning-report.md'),
          jsonlLogPath: jsonlPath,
        },
      },
      { resume: true },
    );

    expect(summary.crashRecoveryCount).toBe(1);
    expect(summary.totals.discovered).toBe(2);
    expect(summary.totals.unreachable).toBe(1);
    expect(summary.totals.verified).toBe(1);
    expect(tirionCalledFor).toEqual(['npm:lodash:1001']);
    expect(existsSync(join(repoDir, '.worktrees', 'fix-stale'))).toBe(false);
    expect(existsSync(workflowPath)).toBe(true);
    expect(existsSync(memoryPath)).toBe(true);
    expect(existsSync(summary.htmlReportPath)).toBe(true);
    expect(existsSync(summary.markdownReportPath)).toBe(true);
    expect(readFileSync(logPath, 'utf8')).toContain('system | process restarted — resuming from trace_reachability');
  });
});
