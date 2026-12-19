import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import type { TracecutConfig } from '../src/config.js';
import { createLogger } from '../src/logger.js';
import { generateMorningReport } from '../src/report/morningReport.js';
import type { CheckpointState } from '../src/types.js';
import { createTestAlert, createTestConfig, createTestReachability } from './helpers/fixtures.js';

function makeConfig(repoPath: string): TracecutConfig {
  return createTestConfig(repoPath, { maxTirionRetries: 2, openPrs: true });
}

function makeSampleState(repoPath: string): CheckpointState {
  const lodashAlert = createTestAlert({
    id: 'npm:lodash:1001',
    source: 'npm_audit',
    severity: 'high',
    title: 'Prototype Pollution <script>alert(1)</script>',
    description: 'lodash issue',
    packageName: 'lodash',
    cweIds: ['CWE-1321'],
  });
  const sonarAlert = createTestAlert({
    id: 'sonar:ts:S3649:src/db.ts:14',
    source: 'sonarqube',
    severity: 'critical',
    title: 'SQL injection risk',
    description: 'Unsanitized SQL query',
    filePath: 'src/db.ts',
    line: 14,
    ruleKey: 'ts:S3649',
    cweIds: ['CWE-89'],
  });
  const deadAlert = createTestAlert({
    id: 'npm:dead-pkg:999',
    source: 'npm_audit',
    severity: 'low',
    title: 'Dead dep issue',
    description: 'dead',
    packageName: 'dead-pkg',
    cweIds: [],
  });

  return {
    schemaVersion: 1,
    runId: 'run-morning-1',
    targetRepoPath: repoPath,
    targetRepoGithub: 'acme/demo',
    startedAt: '2026-12-17T22:00:00.000Z',
    updatedAt: '2026-12-17T23:00:00.000Z',
    lastCompletedStep: 'completed',
    crashRecoveryCount: 1,
    alerts: {
      [lodashAlert.id]: {
        alert: lodashAlert,
        status: 'pr_opened',
        prUrl: 'https://github.com/acme/demo/pull/12',
        reachability: createTestReachability(lodashAlert.id, {
          reason: 'Reachable from src/index.ts',
          callChain: [{ filePath: 'src/index.ts', symbolName: 'import(lodash)', line: 1 }],
          proofPath: ['src/index.ts', 'pkg:lodash (line 1)'],
          analyzedFilesCount: 5,
        }),
        patchAttempts: [],
        updatedAt: '2026-12-17T22:10:00.000Z',
      },
      [sonarAlert.id]: {
        alert: sonarAlert,
        status: 'refused',
        refusalReason: 'npm test failed after patch (2 failing tests)',
        reachability: createTestReachability(sonarAlert.id, {
          reason: 'Reachable from src/index.ts',
          callChain: [{ filePath: 'src/db.ts', symbolName: 'runQuery', line: 14 }],
          proofPath: ['src/index.ts:1 (<module-init>)', 'src/db.ts:14 (runQuery)'],
          analyzedFilesCount: 5,
        }),
        patchAttempts: [],
        updatedAt: '2026-12-17T22:20:00.000Z',
      },
      [deadAlert.id]: {
        alert: deadAlert,
        status: 'unreachable',
        reachability: createTestReachability(deadAlert.id, {
          reachable: false,
          reason: 'Only declared in devDependencies',
          entrypoints: [],
          callChain: [],
          proofPath: [],
          analyzedFilesCount: 5,
        }),
        patchAttempts: [],
        updatedAt: '2026-12-17T22:03:00.000Z',
      },
    },
  };
}

describe('generateMorningReport', () => {
  let tempDir: string;

  beforeEach(() => {
    tempDir = mkdtempSync(join(tmpdir(), 'tracecut-report-'));
  });

  afterEach(() => {
    rmSync(tempDir, { recursive: true, force: true });
  });

  it('writes self-contained HTML and Markdown reports with timeline crash highlight, PR links, and honest confessions', async () => {
    const jsonlPath = join(tempDir, 'runs', 'night-shift.jsonl');
    const textPath = join(tempDir, 'runs', 'night-shift.log');
    const htmlPath = join(tempDir, 'runs', 'morning-report.html');
    const mdPath = join(tempDir, 'runs', 'morning-report.md');

    const logger = createLogger({
      logFilePath: textPath,
      jsonlFilePath: jsonlPath,
      runId: 'run-morning-1',
      component: 'crew',
      echoToConsole: false,
    });
    logger.info('ScoutAgent completed npm audit');
    logger.info('Traced alert reachability', { alertId: 'npm:lodash:1001', reachable: true });
    logger.info('Traced alert reachability', { alertId: 'sonar:ts:S3649:src/db.ts:14', reachable: true });
    logger.info('Traced alert reachability', { alertId: 'npm:dead-pkg:999', reachable: false });
    logger.warn('system | process restarted — resuming from trace_reachability');

    let webhookBody = '';
    const summary = await generateMorningReport(makeSampleState(tempDir), makeConfig(tempDir), {
      htmlOutputPath: htmlPath,
      markdownOutputPath: mdPath,
      jsonlLogPath: jsonlPath,
      webhookUrl: 'https://hooks.example.test/services/123',
      fetchFn: async (_url, init) => {
        webhookBody = String(init?.body ?? '');
        return new Response('ok', { status: 200 });
      },
    });

    expect(summary.totals.discovered).toBe(3);
    expect(summary.totals.prOpened).toBe(1);
    expect(summary.totals.refused).toBe(1);
    expect(summary.totals.unreachable).toBe(1);

    const html = readFileSync(htmlPath, 'utf8');
    expect(html).toContain('3 alerts scanned -&gt; 2 proven reachable -&gt; 1 patched &amp; SonarQube-verified -&gt; 1 refused for human review');
    expect(html).toContain('data:image/svg+xml');
    expect(html).toContain('TRACECUT');
    expect(html).toContain('Night Shift Security Autopsy');
    expect(html).toContain('id="copy-run-id"');
    expect(html).toContain('id="theme-toggle"');
    expect(html).toContain('Print / Save PDF');
    expect(html).toContain('Signal-to-Noise Reduction Funnel');
    expect(html).toContain('Verified Patches');
    expect(html).toContain('Tests Passed');
    expect(html).toContain('Reachability Cleared');
    expect(html).toContain('Refused by Deterministic Gate');
    expect(html).toContain('Recommended Next Step');
    expect(html).toContain('Reachability Matrix &amp; Silenced Noise');
    expect(html).toContain('TracerAgent analyzed <strong class="tabular">3</strong> alert(s)');
    expect(html).toContain('Inspect 3 individual trace verdicts');
    expect(html).toContain('Inspect Raw Audit Log (<span class="tabular">5</span> events)');
    expect(html).toContain('CRASH + RESUME');
    expect(html).toContain('https://github.com/acme/demo/pull/12');
    expect(html).toContain('npm test failed after patch (2 failing tests)');
    expect(html).toContain('Only declared in devDependencies');
    expect(html).toContain('<section class="panel" id="verified-patches">');
    expect(html).toContain('<section class="panel" id="refused-gate">');
    expect(html).not.toContain('< section');
    expect(html).not.toContain('< h2');
    expect(html).toContain('sweep-table-wrap');
    expect(html).toContain('What Tracecut Still Gets Wrong');
    expect(html).not.toContain('https://cdn');
    expect(html).not.toContain('<script>alert(1)</script>');
    expect(html).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');

    const md = readFileSync(mdPath, 'utf8');
    expect(md).toContain('3 alerts scanned -> 2 proven reachable -> 1 patched & SonarQube-verified -> 1 refused for human review');
    expect(md).toContain('TracerAgent analyzed 3 alert(s) — 2 reachable, 1 silenced');
    expect(md).toContain('**[CRASH + RESUME]**');
    expect(md).toContain('Honest Confessions / Needs Your Coffee');

    expect(webhookBody).toContain('3 alerts scanned');
  });

  it('formats multi-hour shift duration accurately and orders sweeps chronologically', async () => {
    const logPath = join(tempDir, 'history.jsonl');
    const htmlPath = join(tempDir, 'report.html');
    const mdPath = join(tempDir, 'report.md');
    writeFileSync(
      logPath,
      [
        JSON.stringify({ runId: 'b', timestamp: '2026-12-18T18:28:00.000Z', message: 'TracerAgent completed reachability analysis', context: { reachableCount: 61, unreachableCount: 42 } }),
        JSON.stringify({ runId: 'a', timestamp: '2026-12-18T10:00:00.000Z', message: 'TracerAgent completed reachability analysis', context: { reachableCount: 61, unreachableCount: 42 } }),
      ].join('\n') + '\n',
      'utf8',
    );

    const state: CheckpointState = {
      schemaVersion: 1,
      runId: 'test-run',
      targetRepoPath: tempDir,
      targetRepoGithub: 'acme/demo',
      startedAt: '2026-12-18T10:00:00.000Z',
      updatedAt: '2026-12-18T18:28:00.000Z',
      lastCompletedStep: 'completed',
      crashRecoveryCount: 0,
      alerts: {},
    };

    await generateMorningReport(state, makeConfig(tempDir), {
      htmlOutputPath: htmlPath,
      markdownOutputPath: mdPath,
      jsonlLogPath: logPath,
      now: () => '2026-12-18T18:28:00.000Z',
    });

    const html = readFileSync(htmlPath, 'utf8');
    expect(html).toContain('8h 28m');
    const idxA = html.indexOf('<code>a</code>');
    const idxB = html.indexOf('<code>b</code>');
    expect(idxA).toBeGreaterThan(-1);
    expect(idxB).toBeGreaterThan(-1);
    expect(idxA).toBeLessThan(idxB);
  });
});
