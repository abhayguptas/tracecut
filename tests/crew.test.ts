import { FileSubagentSessionStore } from '@future-agi/omega-core';
import { execFileSync } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { runNightShiftSweep, runOvernightLoop, selectPatchTasks } from '../src/agents/crew.js';
import type { TracecutConfig } from '../src/config.js';
import { createLogger } from '../src/logger.js';
import { CheckpointStore } from '../src/state/checkpoint.js';
import type { AlertCheckpointRecord } from '../src/types.js';
import { createTirionSupervisor } from '../src/workers/tirionRunner.js';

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
      maxPatchesPerSweep: 2,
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
          npmInstallRunner: async () => ({ stdout: '', stderr: '', exitCode: 0 }),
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

  it('patches 2+ reachable alerts in a single sweep and runs 2 consecutive sweeps without duplicate supervisorId errors', async () => {
    const multiRepoDir = join(tempDir, 'multi-repo');
    mkdirSync(join(multiRepoDir, 'src'), { recursive: true });
    writeFileSync(
      join(multiRepoDir, 'package.json'),
      JSON.stringify({
        name: 'multi-target',
        type: 'module',
        main: 'src/index.ts',
        dependencies: { lodash: '^4.17.20', minimist: '^1.2.5' },
      }),
    );
    writeFileSync(
      join(multiRepoDir, 'src', 'index.ts'),
      [
        "import { merge } from 'lodash';",
        "import minimist from 'minimist';",
        'export const run = () => ({ merged: merge({}, { a: 1 }), args: minimist([]) });',
        'run();',
      ].join('\n'),
    );
    execFileSync('git', ['init', '-b', 'main'], { cwd: multiRepoDir });
    execFileSync('git', ['config', 'user.email', 'test@tracecut.dev'], { cwd: multiRepoDir });
    execFileSync('git', ['config', 'user.name', 'Tracecut Test'], { cwd: multiRepoDir });
    execFileSync('git', ['add', '-A'], { cwd: multiRepoDir });
    execFileSync('git', ['commit', '-m', 'init'], { cwd: multiRepoDir });

    const multiAuditFixture = JSON.stringify({
      auditReportVersion: 2,
      vulnerabilities: {
        lodash: {
          name: 'lodash',
          severity: 'high',
          isDirect: true,
          via: [{ source: 1001, name: 'lodash', title: 'Proto pollution', severity: 'high', cwe: ['CWE-1321'] }],
          range: '<4.17.21',
        },
        minimist: {
          name: 'minimist',
          severity: 'critical',
          isDirect: true,
          via: [{ source: 1002, name: 'minimist', title: 'Proto pollution minimist', severity: 'critical', cwe: ['CWE-1321'] }],
          range: '<1.2.6',
        },
      },
    });

    const binDir = join(tempDir, 'bin');
    mkdirSync(binDir, { recursive: true });
    const countFile = join(tempDir, 'tirion-calls.txt');
    const fakeTirionPath = join(binDir, 'tirion');
    writeFileSync(
      fakeTirionPath,
      [
        '#!/usr/bin/env node',
        "const fs = require('node:fs');",
        "const path = require('node:path');",
        `const countFile = ${JSON.stringify(countFile)};`,
        "const prev = fs.existsSync(countFile) ? Number(fs.readFileSync(countFile, 'utf8')) : 0;",
        'const next = prev + 1;',
        "fs.writeFileSync(countFile, String(next), 'utf8');",
        'if (next === 1) {',
        "  process.stderr.write('transient first-attempt failure\\n');",
        '  process.exit(1);',
        '}',
        "fs.writeFileSync(path.join(process.cwd(), 'src', 'index.ts'), 'export const safe = true;\\n', 'utf8');",
        "fs.writeFileSync(path.join(process.cwd(), 'src', 'index.test.ts'), 'export const ok = true;\\n', 'utf8');",
        "process.stdout.write(JSON.stringify({ summary: 'Patched reachable dependency and added test' }));",
      ].join('\n'),
      'utf8',
    );
    chmodSync(fakeTirionPath, 0o755);

    const statePath = join(tempDir, 'multi-state', 'run-state.json');
    const workflowPath = join(tempDir, 'multi-state', 'omega-workflows.json');
    const memoryPath = join(tempDir, 'multi-state', 'omega-memory.json');
    const sessionStorePath = join(tempDir, 'multi-state', 'subagent-sessions.json');
    const logPath = join(tempDir, 'multi-runs', 'night-shift.log');
    const jsonlPath = join(tempDir, 'multi-runs', 'night-shift.jsonl');
    const logger = createLogger({ logFilePath: logPath, jsonlFilePath: jsonlPath });
    const multiConfig: TracecutConfig = { ...config, targetRepoPath: multiRepoDir };

    const controller = new AbortController();
    let sleepCalls = 0;
    const prevPath = process.env.PATH ?? '';
    process.env.PATH = `${binDir}:${prevPath}`;

    try {
      const lastSummary = await runOvernightLoop(
        multiConfig,
        { once: false, signal: controller.signal },
        {
          stateFilePath: statePath,
          workflowStorePath: workflowPath,
          memoryStorePath: memoryPath,
          logger,
          npmAuditOptions: {
            runCommand: async () => ({ stdout: multiAuditFixture, stderr: '', exitCode: 1 }),
          },
          sonarOptions: {
            fetchFn: async () =>
              new Response(JSON.stringify({ paging: { pageIndex: 1, pageSize: 100, total: 0 }, issues: [], hotspots: [] }), { status: 200 }),
          },
          tirionOptions: {
            sessionStorePath,
            npmInstallRunner: async () => ({ stdout: '', stderr: '', exitCode: 0 }),
          },
          verifyOptions: {
            execCommand: async () => ({ stdout: '2 tests passed', stderr: '', exitCode: 0 }),
          },
          morningReportOptions: {
            htmlOutputPath: join(tempDir, 'multi-runs', 'morning-report.html'),
            markdownOutputPath: join(tempDir, 'multi-runs', 'morning-report.md'),
            jsonlLogPath: jsonlPath,
          },
          sleepFn: async () => {
            sleepCalls += 1;
            if (sleepCalls >= 2) {
              controller.abort();
            }
          },
        },
      );

      expect(sleepCalls).toBe(2);
      expect(lastSummary.totals.discovered).toBe(2);
      expect(lastSummary.totals.verified).toBe(2);
      expect(Number(readFileSync(countFile, 'utf8'))).toBe(5);

      const sessions = await new FileSubagentSessionStore(sessionStorePath).list();
      expect(sessions).toHaveLength(5);

      // Verify supervisorId was disposed cleanly at the end of the sweep
      const probeSupervisor = createTirionSupervisor(sessionStorePath);
      probeSupervisor.dispose();
    } finally {
      process.env.PATH = prevPath;
    }
  }, 15_000);

  it('deduplicates npm advisories by package, prioritizes Sonar TS alerts first, and caps patches per sweep', async () => {
    const makeReach = (alertId: string) => ({
      alertId,
      reachable: true,
      confidence: 'deterministic' as const,
      reason: 'Reachable',
      entrypoints: [{ filePath: 'src/index.ts', symbolName: '<module-init>', line: 1 }],
      callChain: [{ filePath: 'src/index.ts', symbolName: '<module-init>', line: 1 }],
      proofPath: ['src/index.ts:1'],
      analyzedFilesCount: 1,
      analyzedAt: '2026-12-18T00:00:00.000Z',
    });

    const sampleRecords: AlertCheckpointRecord[] = [
      {
        alert: {
          id: 'npm:js-yaml:101',
          source: 'npm_audit',
          severity: 'medium',
          title: 'js-yaml advisory 1',
          description: 'desc',
          packageName: 'js-yaml',
          cweIds: [],
          discoveredAt: '2026-12-18T00:00:00.000Z',
        },
        status: 'reachable',
        reachability: makeReach('npm:js-yaml:101'),
        patchAttempts: [],
        updatedAt: '2026-12-18T00:00:00.000Z',
      },
      {
        alert: {
          id: 'npm:js-yaml:102',
          source: 'npm_audit',
          severity: 'high',
          title: 'js-yaml advisory 2',
          description: 'desc',
          packageName: 'js-yaml',
          cweIds: [],
          discoveredAt: '2026-12-18T00:00:00.000Z',
        },
        status: 'reachable',
        reachability: makeReach('npm:js-yaml:102'),
        patchAttempts: [],
        updatedAt: '2026-12-18T00:00:00.000Z',
      },
      {
        alert: {
          id: 'npm:minimist:201',
          source: 'npm_audit',
          severity: 'low',
          title: 'minimist advisory',
          description: 'desc',
          packageName: 'minimist',
          cweIds: [],
          discoveredAt: '2026-12-18T00:00:00.000Z',
        },
        status: 'reachable',
        reachability: makeReach('npm:minimist:201'),
        patchAttempts: [],
        updatedAt: '2026-12-18T00:00:00.000Z',
      },
      {
        alert: {
          id: 'sonar:typescript:S5689:src/index.ts:1',
          source: 'sonarqube',
          severity: 'medium',
          title: 'Expose header',
          description: 'desc',
          filePath: 'src/index.ts',
          line: 1,
          ruleKey: 'typescript:S5689',
          cweIds: [],
          discoveredAt: '2026-12-18T00:00:00.000Z',
        },
        status: 'reachable',
        reachability: makeReach('sonar:typescript:S5689:src/index.ts:1'),
        patchAttempts: [],
        updatedAt: '2026-12-18T00:00:00.000Z',
      },
    ];

    const selected = selectPatchTasks(sampleRecords, 2);
    expect(selected).toHaveLength(2);
    expect(selected[0]?.primary.alert.id).toBe('sonar:typescript:S5689:src/index.ts:1');
    expect(selected[1]?.primary.alert.id).toBe('npm:js-yaml:102');
    expect(selected[1]?.records.map((r) => r.alert.id)).toEqual(['npm:js-yaml:102', 'npm:js-yaml:101']);

    // Verify full sweep runs only those 2 tasks, marks both js-yaml advisories verified, and defers minimist
    const groupedRepoDir = join(tempDir, 'grouped-repo');
    mkdirSync(join(groupedRepoDir, 'src'), { recursive: true });
    writeFileSync(
      join(groupedRepoDir, 'package.json'),
      JSON.stringify({
        name: 'grouped-target',
        type: 'module',
        main: 'src/index.ts',
        dependencies: { 'js-yaml': '^3.14.0', minimist: '^1.2.5' },
      }),
    );
    writeFileSync(
      join(groupedRepoDir, 'src', 'index.ts'),
      "import yaml from 'js-yaml';\nimport minimist from 'minimist';\nexport const run = () => ({ yaml, args: minimist([]) });\nrun();\n",
    );
    execFileSync('git', ['init', '-b', 'main'], { cwd: groupedRepoDir });
    execFileSync('git', ['config', 'user.email', 'test@tracecut.dev'], { cwd: groupedRepoDir });
    execFileSync('git', ['config', 'user.name', 'Tracecut Test'], { cwd: groupedRepoDir });
    execFileSync('git', ['add', '-A'], { cwd: groupedRepoDir });
    execFileSync('git', ['commit', '-m', 'init'], { cwd: groupedRepoDir });

    const groupedAudit = JSON.stringify({
      auditReportVersion: 2,
      vulnerabilities: {
        'js-yaml': {
          name: 'js-yaml',
          severity: 'high',
          isDirect: true,
          via: [
            { source: 101, name: 'js-yaml', title: 'js-yaml vuln 1', severity: 'medium' },
            { source: 102, name: 'js-yaml', title: 'js-yaml vuln 2', severity: 'high' },
          ],
        },
        minimist: {
          name: 'minimist',
          severity: 'low',
          isDirect: true,
          via: [{ source: 201, name: 'minimist', title: 'minimist low vuln', severity: 'low' }],
        },
      },
    });
    const sonarPayload = {
      paging: { pageIndex: 1, pageSize: 100, total: 1 },
      issues: [
        {
          key: 'sonar-issue-1',
          rule: 'typescript:S5689',
          severity: 'MAJOR',
          component: 'acme_demo-target:src/index.ts',
          line: 3,
          message: 'Disable powered-by header',
          status: 'OPEN',
        },
      ],
      hotspots: [],
    };

    const statePath = join(tempDir, 'grouped-state', 'run-state.json');
    const patchedAlertIds: string[] = [];
    const summary = await runNightShiftSweep(
      { ...config, targetRepoPath: groupedRepoDir, maxPatchesPerSweep: 2 },
      {
        stateFilePath: statePath,
        workflowStorePath: join(tempDir, 'grouped-state', 'omega-workflows.json'),
        memoryStorePath: join(tempDir, 'grouped-state', 'omega-memory.json'),
        logger: createLogger({
          logFilePath: join(tempDir, 'grouped-runs', 'night-shift.log'),
          jsonlFilePath: join(tempDir, 'grouped-runs', 'night-shift.jsonl'),
          echoToConsole: false,
        }),
        npmAuditOptions: { runCommand: async () => ({ stdout: groupedAudit, stderr: '', exitCode: 1 }) },
        sonarOptions: {
          fetchFn: async (url) => {
            if (url.includes('/api/issues/search')) {
              return new Response(JSON.stringify(sonarPayload), { status: 200 });
            }
            if (url.includes('/api/qualitygates/project_status')) {
              return new Response(JSON.stringify({ projectStatus: { status: 'OK' } }), { status: 200 });
            }
            return new Response(JSON.stringify({ paging: { pageIndex: 1, pageSize: 100, total: 0 }, hotspots: [] }), { status: 200 });
          },
        },
        tirionOptions: {
          sessionStorePath: join(tempDir, 'grouped-state', 'sessions.json'),
          npmInstallRunner: async () => ({ stdout: '', stderr: '', exitCode: 0 }),
          tirionExecutor: async (input) => {
            patchedAlertIds.push(input.alertId);
            if (input.alertId.includes('js-yaml')) {
              expect(input.prompt).toContain('Grouped advisories for this package');
            }
            writeFileSync(join(input.worktreePath, 'src', 'index.ts'), 'export const safe = true;\n', 'utf8');
            writeFileSync(join(input.worktreePath, 'src', 'index.test.ts'), 'export const ok = true;\n', 'utf8');
            return {
              id: `s-${patchedAlertIds.length}`, profileId: 'p', profileName: 'tirion', runtime: 'code-agent',
              status: 'succeeded', command: 'tirion', args: [], cwd: input.worktreePath,
              startedAt: '', endedAt: '', durationMs: 5, exitCode: 0,
              stdout: JSON.stringify({ summary: 'Patched grouped task' }), stderr: '',
              timedOut: false, cancelled: false, timeoutMs: 300000, summary: 'ok',
              evidence: { commandLine: [], sandboxMode: 'local', taskPreview: '', stdoutPreview: '', stderrPreview: '', stdoutBytes: 0, stderrBytes: 0 },
            };
          },
        },
        verifyOptions: {
          execCommand: async (cmd, args) => {
            if (cmd === 'git' && args[0] === 'diff') {
              return { stdout: 'src/index.ts\nsrc/index.test.ts\n', stderr: '', exitCode: 0 };
            }
            return { stdout: 'ok', stderr: '', exitCode: 0 };
          },
          fetchFn: async () => new Response(JSON.stringify({ projectStatus: { status: 'OK' } }), { status: 200 }),
        },
        morningReportOptions: {
          htmlOutputPath: join(tempDir, 'grouped-runs', 'morning-report.html'),
          markdownOutputPath: join(tempDir, 'grouped-runs', 'morning-report.md'),
          jsonlLogPath: join(tempDir, 'grouped-runs', 'night-shift.jsonl'),
        },
      },
    );

    expect(patchedAlertIds).toEqual(['sonar:typescript:S5689:src/index.ts:3', 'npm:js-yaml:102']);
    expect(summary.totals.discovered).toBe(4);
    expect(summary.totals.verified).toBe(3);
    expect(summary.totals.reachable).toBe(1);
    const persisted = new CheckpointStore(statePath).loadOrCreate({
      targetRepoPath: groupedRepoDir,
      targetRepoGithub: config.targetRepoGithub,
      resume: true,
    });
    expect(persisted.alerts['npm:js-yaml:101']?.status).toBe('verified');
    expect(persisted.alerts['npm:js-yaml:102']?.status).toBe('verified');
    expect(persisted.alerts['npm:minimist:201']?.status).toBe('reachable');
  });
});
