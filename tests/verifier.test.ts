import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import type { TracecutConfig } from '../src/config.js';
import { verifyAndPublishPatch } from '../src/gate/verifier.js';
import {
  createTestAlert,
  createTestConfig,
  createTestLogger,
  createTestReachability,
  setupPatchingCheckpoint,
} from './helpers/fixtures.js';

describe('Gatekeeper verifier', () => {
  let tempDir: string;
  let config: TracecutConfig;

  beforeEach(() => {
    tempDir = mkdtempSync(join(tmpdir(), 'tracecut-gate-'));
    config = createTestConfig(tempDir, { maxTirionRetries: 2, openPrs: true });
  });

  afterEach(() => {
    rmSync(tempDir, { recursive: true, force: true });
  });

  function setupGateScenario() {
    const alert = createTestAlert({
      id: 'sonar:typescript:S3649:src/db.ts:10',
      filePath: 'src/db.ts',
      line: 10,
      title: 'SQL injection',
      description: 'SQL injection',
    });
    const reachability = createTestReachability(alert.id, {
      reason: 'Reachable',
      callChain: [{ filePath: 'src/db.ts', symbolName: 'query', line: 10 }],
      proofPath: ['src/index.ts:1 (<module-init>)', 'src/db.ts:10 (query)'],
      analyzedFilesCount: 2,
    });
    const checkpoint = setupPatchingCheckpoint(tempDir, tempDir, [{ alert, reachability }]);
    const logger = createTestLogger(tempDir);
    return { alert, reachability, checkpoint, logger };
  }

  it('honestly refuses a patch when target repo npm test fails', async () => {
    const { alert, reachability, checkpoint, logger } = setupGateScenario();

    const result = await verifyAndPublishPatch(
      config, alert, reachability, tempDir, 'tracecut/fix-1', checkpoint, logger,
      {
        gitRunner: async () => ({ stdout: '', stderr: '', exitCode: 0 }),
        execCommand: async () => ({ stdout: '', stderr: '1 failing test', exitCode: 1 }),
      },
    );

    expect(result.verified).toBe(false);
    expect(result.prOpened).toBe(false);
    expect(result.refusalReason).toContain('npm test failed');
    expect(checkpoint.getState().alerts[alert.id]?.status).toBe('refused');
  });

  it('refuses when SonarQube Quality Gate returns ERROR', async () => {
    const { alert, reachability, checkpoint, logger } = setupGateScenario();

    const result = await verifyAndPublishPatch(
      config, alert, reachability, tempDir, 'tracecut/fix-1', checkpoint, logger,
      {
        gitRunner: async () => ({ stdout: '', stderr: '', exitCode: 0 }),
        execCommand: async () => ({ stdout: 'all tests passed', stderr: '', exitCode: 0 }),
        fetchFn: async () =>
          new Response(
            JSON.stringify({
              projectStatus: {
                status: 'ERROR',
                conditions: [{ metricKey: 'new_vulnerabilities', status: 'ERROR', actualValue: '1' }],
              },
            }),
            { status: 200 },
          ),
      },
    );

    expect(result.verified).toBe(false);
    expect(result.refusalReason).toContain('Quality Gate status is ERROR');
    expect(checkpoint.getState().alerts[alert.id]?.status).toBe('refused');
  });

  it('guards against duplicate PRs via gh pr list and opens PR when none exists', async () => {
    const { alert, reachability, checkpoint, logger } = setupGateScenario();

    let prCreateCalls = 0;
    const result = await verifyAndPublishPatch(
      config, alert, reachability, tempDir, 'tracecut/fix-1', checkpoint, logger,
      {
        gitRunner: async () => ({ stdout: '', stderr: '', exitCode: 0 }),
        fetchFn: async () => new Response(JSON.stringify({ projectStatus: { status: 'OK' } }), { status: 200 }),
        execCommand: async (cmd, args) => {
          if (cmd === 'npm' && args[0] === 'test') return { stdout: 'Tests: 4 passed', stderr: '', exitCode: 0 };
          if (cmd === 'git' && args[0] === 'diff') return { stdout: 'src/db.ts\n', stderr: '', exitCode: 0 };
          if (cmd === 'gh' && args[1] === 'list') {
            return { stdout: JSON.stringify([{ number: 7, url: 'https://github.com/acme/demo/pull/7' }]), stderr: '', exitCode: 0 };
          }
          if (cmd === 'gh' && args[1] === 'create') prCreateCalls += 1;
          return { stdout: '', stderr: '', exitCode: 0 };
        },
      },
    );

    expect(result.verified).toBe(true);
    expect(result.prOpened).toBe(true);
    expect(result.prUrl).toBe('https://github.com/acme/demo/pull/7');
    expect(prCreateCalls).toBe(0);
    expect(checkpoint.getState().alerts[alert.id]?.status).toBe('pr_opened');
  });
});
