import { FileSubagentSessionStore } from '@future-agi/omega-core';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { runNightShiftSweep, runOvernightLoop, selectPatchTasks } from '../src/agents/crew.js';
import type { TracecutConfig } from '../src/config.js';
import { createLogger } from '../src/logger.js';
import { CheckpointStore } from '../src/state/checkpoint.js';
import type { AlertCheckpointRecord } from '../src/types.js';
import { createTirionSupervisor } from '../src/workers/tirionRunner.js';
import {
  createAuditFixtureJson,
  createCommonSweepDeps,
  createFakeTirionBinary,
  createSubagentResult,
  createSweepPaths,
  createTestAlert,
  createTestConfig,
  createTestLogger,
  createTestReachability,
  initGitRepo,
} from './helpers/fixtures.js';

const AUDIT_FIXTURE = createAuditFixtureJson({
  lodash: {
    severity: 'high',
    range: '<4.17.21',
    via: [{ source: 1001, title: 'Proto pollution', severity: 'high', cwe: ['CWE-1321'] }],
  },
  'dead-pkg': {
    severity: 'critical',
    range: '<1.0.0',
    via: [{ source: 2002, title: 'Dead pkg vuln', severity: 'critical', cwe: ['CWE-79'] }],
  },
});

describe('Omega 4-agent crew', () => {
  let tempDir: string;
  let repoDir: string;
  let config: TracecutConfig;

  beforeEach(() => {
    tempDir = mkdtempSync(join(tmpdir(), 'tracecut-crew-'));
    repoDir = join(tempDir, 'target-repo');
    initGitRepo(repoDir, {
      packageJson: {
        name: 'demo-target',
        type: 'module',
        main: 'src/index.ts',
        dependencies: { lodash: '^4.17.20' },
      },
      files: {
        'src/index.ts': "import { merge } from 'lodash';\nexport const run = () => merge({}, { a: 1 });\nrun();\n",
        'src/dead.ts': "import unusedPkg from 'dead-pkg';\nexport const dead = () => unusedPkg;\n",
      },
    });
    config = createTestConfig(repoDir, { targetRepoGithub: 'acme/demo-target', sonarProjectKey: 'acme_demo-target' });
  });

  afterEach(() => {
    rmSync(tempDir, { recursive: true, force: true });
  });

  it('orchestrates Scout -> Tracer -> Patcher -> Gatekeeper and resumes cleanly after crash', async () => {
    const paths = createSweepPaths(tempDir);
    const logger = createLogger({ logFilePath: paths.logPath, jsonlFilePath: paths.jsonlPath, echoToConsole: false });

    const preCrash = new CheckpointStore(paths.statePath);
    preCrash.loadOrCreate({ runId: 'run-resumed-1', targetRepoPath: repoDir, targetRepoGithub: config.targetRepoGithub });
    const deadAlert = createTestAlert({
      id: 'npm:dead-pkg:2002',
      source: 'npm_audit',
      severity: 'critical',
      title: 'Dead pkg vuln',
      description: 'dead',
      packageName: 'dead-pkg',
      cweIds: ['CWE-79'],
    });
    const lodashAlert = createTestAlert({
      id: 'npm:lodash:1001',
      source: 'npm_audit',
      severity: 'high',
      title: 'Proto pollution',
      description: 'lodash',
      packageName: 'lodash',
      cweIds: ['CWE-1321'],
    });
    preCrash.registerDiscoveredAlerts([deadAlert, lodashAlert]);
    preCrash.markStepCompleted('scout_sonarqube');
    preCrash.transitionAlert(deadAlert.id, 'unreachable');
    preCrash.transitionAlert(lodashAlert.id, 'reachable', {
      reachability: createTestReachability(lodashAlert.id, {
        reason: 'Reachable',
        callChain: [{ filePath: 'src/index.ts', symbolName: 'import(lodash)', line: 1 }],
        proofPath: ['src/index.ts', 'pkg:lodash (line 1)'],
        analyzedFilesCount: 2,
      }),
    });
    preCrash.transitionAlert(lodashAlert.id, 'patching');
    preCrash.markStepCompleted('trace_reachability');

    mkdirSync(join(repoDir, '.worktrees', 'fix-stale'), { recursive: true });

    const tirionCalledFor: string[] = [];
    const summary = await runNightShiftSweep(
      config,
      createCommonSweepDeps(paths, logger, {
        npmAuditOptions: { runCommand: async () => ({ stdout: AUDIT_FIXTURE, stderr: '', exitCode: 1 }) },
        tirionOptions: {
          sessionStorePath: paths.sessionStorePath,
          npmInstallRunner: async () => ({ stdout: '', stderr: '', exitCode: 0 }),
          tirionExecutor: async (input) => {
            tirionCalledFor.push(input.alertId);
            writeFileSync(join(input.worktreePath, 'src', 'index.ts'), 'export const safe = true;\n', 'utf8');
            writeFileSync(join(input.worktreePath, 'src', 'index.test.ts'), 'export const ok = true;\n', 'utf8');
            return createSubagentResult(input.worktreePath, {
              stdout: JSON.stringify({ summary: 'Removed lodash usage and added test' }),
            });
          },
        },
        verifyOptions: { execCommand: async () => ({ stdout: '1 test passed', stderr: '', exitCode: 0 }) },
      }),
      { resume: true },
    );

    expect(summary.crashRecoveryCount).toBe(1);
    expect(summary.totals.discovered).toBe(2);
    expect(summary.totals.unreachable).toBe(1);
    expect(summary.totals.verified).toBe(1);
    expect(tirionCalledFor).toEqual(['npm:lodash:1001']);
    expect(existsSync(join(repoDir, '.worktrees', 'fix-stale'))).toBe(false);
    expect(existsSync(paths.workflowPath)).toBe(true);
    expect(existsSync(paths.memoryPath)).toBe(true);
    expect(existsSync(summary.htmlReportPath)).toBe(true);
    expect(existsSync(summary.markdownReportPath)).toBe(true);
    expect(readFileSync(paths.logPath, 'utf8')).toContain('system | process restarted — resuming from trace_reachability');
  });

  it('patches 2+ reachable alerts in a single sweep and runs 2 consecutive sweeps without duplicate supervisorId errors', async () => {
    const multiRepoDir = join(tempDir, 'multi-repo');
    initGitRepo(multiRepoDir, {
      packageJson: {
        name: 'multi-target',
        type: 'module',
        main: 'src/index.ts',
        dependencies: { lodash: '^4.17.20', minimist: '^1.2.5' },
      },
      files: {
        'src/index.ts': [
          "import { merge } from 'lodash';",
          "import minimist from 'minimist';",
          'export const run = () => ({ merged: merge({}, { a: 1 }), args: minimist([]) });',
          'run();',
        ].join('\n'),
      },
    });

    const multiAuditFixture = createAuditFixtureJson({
      lodash: {
        severity: 'high',
        range: '<4.17.21',
        via: [{ source: 1001, title: 'Proto pollution', severity: 'high', cwe: ['CWE-1321'] }],
      },
      minimist: {
        severity: 'critical',
        range: '<1.2.6',
        via: [{ source: 1002, title: 'Proto pollution minimist', severity: 'critical', cwe: ['CWE-1321'] }],
      },
    });

    const binDir = join(tempDir, 'bin');
    const countFile = join(tempDir, 'tirion-calls.txt');
    createFakeTirionBinary(binDir, countFile, { summary: 'Patched reachable dependency and added test' });

    const paths = createSweepPaths(join(tempDir, 'multi'));
    const logger = createTestLogger(join(tempDir, 'multi'));
    const multiConfig: TracecutConfig = { ...config, targetRepoPath: multiRepoDir };

    const controller = new AbortController();
    let sleepCalls = 0;
    const prevPath = process.env.PATH ?? '';
    process.env.PATH = `${binDir}:${prevPath}`;

    try {
      const lastSummary = await runOvernightLoop(
        multiConfig,
        { once: false, signal: controller.signal },
        createCommonSweepDeps(paths, logger, {
          npmAuditOptions: { runCommand: async () => ({ stdout: multiAuditFixture, stderr: '', exitCode: 1 }) },
          tirionOptions: {
            sessionStorePath: paths.sessionStorePath,
            npmInstallRunner: async () => ({ stdout: '', stderr: '', exitCode: 0 }),
          },
          verifyOptions: { execCommand: async () => ({ stdout: '2 tests passed', stderr: '', exitCode: 0 }) },
          sleepFn: async () => {
            sleepCalls += 1;
            if (sleepCalls >= 2) controller.abort();
          },
        }),
      );

      expect(sleepCalls).toBe(2);
      expect(lastSummary.totals.discovered).toBe(2);
      expect(lastSummary.totals.verified).toBe(2);
      expect(Number(readFileSync(countFile, 'utf8'))).toBe(5);

      const sessions = await new FileSubagentSessionStore(paths.sessionStorePath).list();
      expect(sessions).toHaveLength(5);

      createTirionSupervisor(paths.sessionStorePath).dispose();
    } finally {
      process.env.PATH = prevPath;
    }
  }, 15_000);

  it('deduplicates npm advisories by package, prioritizes Sonar TS alerts first, and caps patches per sweep', async () => {
    const buildReachableRecord = (overrides: Parameters<typeof createTestAlert>[0]): AlertCheckpointRecord => {
      const alert = createTestAlert(overrides);
      return {
        alert,
        status: 'reachable',
        reachability: createTestReachability(alert.id),
        patchAttempts: [],
        updatedAt: '2026-12-18T00:00:00.000Z',
      };
    };

    const sampleRecords: AlertCheckpointRecord[] = [
      buildReachableRecord({ id: 'npm:js-yaml:101', source: 'npm_audit', severity: 'medium', packageName: 'js-yaml' }),
      buildReachableRecord({ id: 'npm:js-yaml:102', source: 'npm_audit', severity: 'high', packageName: 'js-yaml' }),
      buildReachableRecord({ id: 'npm:minimist:201', source: 'npm_audit', severity: 'low', packageName: 'minimist' }),
      buildReachableRecord({
        id: 'sonar:typescript:S5689:src/index.ts:1',
        source: 'sonarqube',
        severity: 'medium',
        ruleKey: 'typescript:S5689',
      }),
    ];

    const selected = selectPatchTasks(sampleRecords, 2);
    expect(selected).toHaveLength(2);
    expect(selected[0]?.primary.alert.id).toBe('sonar:typescript:S5689:src/index.ts:1');
    expect(selected[1]?.primary.alert.id).toBe('npm:js-yaml:102');
    expect(selected[1]?.records.map((r) => r.alert.id)).toEqual(['npm:js-yaml:102', 'npm:js-yaml:101']);

    const groupedRepoDir = join(tempDir, 'grouped-repo');
    initGitRepo(groupedRepoDir, {
      packageJson: {
        name: 'grouped-target',
        type: 'module',
        main: 'src/index.ts',
        dependencies: { 'js-yaml': '^3.14.0', minimist: '^1.2.5' },
      },
      files: {
        'src/index.ts': "import yaml from 'js-yaml';\nimport minimist from 'minimist';\nexport const run = () => ({ yaml, args: minimist([]) });\nrun();\n",
      },
    });

    const groupedAudit = createAuditFixtureJson({
      'js-yaml': {
        severity: 'high',
        via: [
          { source: 101, title: 'js-yaml vuln 1', severity: 'medium' },
          { source: 102, title: 'js-yaml vuln 2', severity: 'high' },
        ],
      },
      minimist: {
        severity: 'low',
        via: [{ source: 201, title: 'minimist low vuln', severity: 'low' }],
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

    const paths = createSweepPaths(join(tempDir, 'grouped'));
    const logger = createTestLogger(join(tempDir, 'grouped'));
    const patchedAlertIds: string[] = [];
    const summary = await runNightShiftSweep(
      { ...config, targetRepoPath: groupedRepoDir, maxPatchesPerSweep: 2 },
      createCommonSweepDeps(paths, logger, {
        npmAuditOptions: { runCommand: async () => ({ stdout: groupedAudit, stderr: '', exitCode: 1 }) },
        sonarOptions: {
          fetchFn: async (url) => {
            if (url.includes('/api/issues/search')) return new Response(JSON.stringify(sonarPayload), { status: 200 });
            if (url.includes('/api/qualitygates/project_status')) {
              return new Response(JSON.stringify({ projectStatus: { status: 'OK' } }), { status: 200 });
            }
            return new Response(JSON.stringify({ paging: { pageIndex: 1, pageSize: 100, total: 0 }, hotspots: [] }), { status: 200 });
          },
        },
        tirionOptions: {
          sessionStorePath: paths.sessionStorePath,
          npmInstallRunner: async () => ({ stdout: '', stderr: '', exitCode: 0 }),
          tirionExecutor: async (input) => {
            patchedAlertIds.push(input.alertId);
            if (input.alertId.includes('js-yaml')) {
              expect(input.prompt).toContain('Grouped advisories for this package');
            }
            writeFileSync(join(input.worktreePath, 'src', 'index.ts'), 'export const safe = true;\n', 'utf8');
            writeFileSync(join(input.worktreePath, 'src', 'index.test.ts'), 'export const ok = true;\n', 'utf8');
            return createSubagentResult(input.worktreePath, {
              id: `s-${patchedAlertIds.length}`,
              stdout: JSON.stringify({ summary: 'Patched grouped task' }),
            });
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
      }),
    );

    expect(patchedAlertIds).toEqual(['sonar:typescript:S5689:src/index.ts:3', 'npm:js-yaml:102']);
    expect(summary.totals.discovered).toBe(4);
    expect(summary.totals.verified).toBe(3);
    expect(summary.totals.reachable).toBe(1);
    const persisted = new CheckpointStore(paths.statePath).loadOrCreate({
      targetRepoPath: groupedRepoDir,
      targetRepoGithub: config.targetRepoGithub,
      resume: true,
    });
    expect(persisted.alerts['npm:js-yaml:101']?.status).toBe('verified');
    expect(persisted.alerts['npm:js-yaml:102']?.status).toBe('verified');
    expect(persisted.alerts['npm:minimist:201']?.status).toBe('reachable');
  });
});
