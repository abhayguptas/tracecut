import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import {
  AlertNotFoundError,
  CheckpointCorruptedError,
  CheckpointStore,
  InvalidStateTransitionError,
  readCheckpointFile,
  writeStateAtomically,
} from '../src/state/checkpoint.js';
import type { PatchAttempt, SecurityAlert } from '../src/types.js';

function makeAlert(id: string, source: 'npm_audit' | 'sonarqube' = 'npm_audit'): SecurityAlert {
  return {
    id,
    source,
    severity: 'high',
    title: `Alert ${id}`,
    description: `Security issue ${id}`,
    cweIds: ['CWE-79'],
    discoveredAt: '2026-12-17T18:00:00.000Z',
  };
}

function makePatchAttempt(alertId: string, attemptNumber: number): PatchAttempt {
  return {
    alertId,
    attemptNumber,
    worktreePath: `/tmp/worktrees/${alertId}`,
    branchName: `tracecut/${alertId}`,
    startedAt: '2026-12-17T18:05:00.000Z',
    finishedAt: '2026-12-17T18:06:00.000Z',
    outcome: 'patched',
    commitSha: 'abc1234',
    regressionTestAdded: true,
    testsPassed: true,
    sonarGatePassed: true,
    summary: 'Patched vulnerable call site and added regression test.',
  };
}

describe('CheckpointStore', () => {
  let tempDir: string;
  let statePath: string;

  beforeEach(() => {
    tempDir = mkdtempSync(join(tmpdir(), 'tracecut-ckpt-'));
    statePath = join(tempDir, 'state', 'run-state.json');
  });

  afterEach(() => {
    rmSync(tempDir, { recursive: true, force: true });
  });

  it('writes state atomically and leaves no temporary files behind', () => {
    const store = new CheckpointStore(statePath);
    const initial = store.loadOrCreate({
      runId: 'run-atomic-1',
      targetRepoPath: '/repos/demo',
      targetRepoGithub: 'acme/demo',
    });

    expect(initial.schemaVersion).toBe(1);
    expect(initial.crashRecoveryCount).toBe(0);
    expect(initial.lastCompletedStep).toBe('initialized');

    const files = readdirSync(join(tempDir, 'state'));
    expect(files).toEqual(['run-state.json']);

    const persisted = readCheckpointFile(statePath);
    expect(persisted.runId).toBe('run-atomic-1');
  });

  it('preserves prior state intact and cleans up temp file if a crash happens before rename', () => {
    const store = new CheckpointStore(statePath);
    const original = store.loadOrCreate({
      runId: 'run-safe-1',
      targetRepoPath: '/repos/demo',
      targetRepoGithub: 'acme/demo',
    });

    const modified = {
      ...original,
      lastCompletedStep: 'patch_alerts' as const,
    };

    expect(() =>
      writeStateAtomically(statePath, modified, {
        beforeRename: (tempFilePath) => {
          expect(readFileSync(tempFilePath, 'utf8')).toContain('patch_alerts');
          throw new Error('Simulated SIGKILL before rename');
        },
      }),
    ).toThrow('Simulated SIGKILL before rename');

    const stateDirFiles = readdirSync(join(tempDir, 'state'));
    expect(stateDirFiles).toEqual(['run-state.json']);

    const intact = readCheckpointFile(statePath);
    expect(intact.lastCompletedStep).toBe('initialized');
  });

  it('throws CheckpointCorruptedError on invalid JSON or schema mismatch', () => {
    const store = new CheckpointStore(statePath);
    store.loadOrCreate({
      runId: 'run-corrupt',
      targetRepoPath: '/repos/demo',
      targetRepoGithub: 'acme/demo',
    });

    writeFileSync(statePath, '{not-valid-json', 'utf8');
    expect(() => readCheckpointFile(statePath)).toThrow(CheckpointCorruptedError);

    writeFileSync(statePath, JSON.stringify({ schemaVersion: 99 }), 'utf8');
    expect(() => readCheckpointFile(statePath)).toThrow(CheckpointCorruptedError);
  });

  it('resumes after crash, increments crashRecoveryCount, and skips completed alerts/steps', () => {
    const initialStore = new CheckpointStore(statePath);
    initialStore.loadOrCreate({
      runId: 'run-crash-resume',
      targetRepoPath: '/repos/demo',
      targetRepoGithub: 'acme/demo',
    });

    initialStore.registerDiscoveredAlerts([
      makeAlert('npm-1'),
      makeAlert('npm-2'),
      makeAlert('sonar-1', 'sonarqube'),
      makeAlert('sonar-2', 'sonarqube'),
    ]);
    initialStore.markStepCompleted('scout_sonarqube');

    initialStore.transitionAlert('npm-1', 'unreachable');
    initialStore.transitionAlert('npm-2', 'reachable');
    initialStore.transitionAlert('npm-2', 'patching');
    initialStore.transitionAlert('npm-2', 'verified');
    initialStore.transitionAlert('sonar-1', 'reachable');
    initialStore.transitionAlert('sonar-1', 'patching');

    // Simulate process crash and restart with --resume
    const resumedStore = new CheckpointStore(statePath);
    const resumed = resumedStore.loadOrCreate({
      targetRepoPath: '/repos/demo',
      targetRepoGithub: 'acme/demo',
      resume: true,
    });

    expect(resumed.runId).toBe('run-crash-resume');
    expect(resumed.crashRecoveryCount).toBe(1);
    expect(resumed.lastCompletedStep).toBe('scout_sonarqube');

    // Completed steps are skipped; incomplete steps are not
    expect(resumedStore.shouldSkipStep('scout_npm_audit')).toBe(true);
    expect(resumedStore.shouldSkipStep('scout_sonarqube')).toBe(true);
    expect(resumedStore.shouldSkipStep('trace_reachability')).toBe(false);

    // Re-registering discovered alerts does not clobber existing statuses
    const newlyAdded = resumedStore.registerDiscoveredAlerts([
      makeAlert('npm-1'),
      makeAlert('npm-2'),
      makeAlert('sonar-1', 'sonarqube'),
      makeAlert('sonar-2', 'sonarqube'),
      makeAlert('npm-3'),
    ]);
    expect(newlyAdded).toBe(1);
    expect(resumedStore.getState().alerts['npm-2']?.status).toBe('verified');

    // Reachability stage skips anything already past 'discovered'
    expect(resumedStore.shouldSkipAlert('npm-1', 'reachability')).toBe(true);
    expect(resumedStore.shouldSkipAlert('npm-2', 'reachability')).toBe(true);
    expect(resumedStore.shouldSkipAlert('sonar-1', 'reachability')).toBe(true);
    expect(resumedStore.shouldSkipAlert('sonar-2', 'reachability')).toBe(false);
    expect(resumedStore.shouldSkipAlert('npm-3', 'reachability')).toBe(false);

    // Patching stage skips terminal/untraced alerts, but resumes mid-patching 'sonar-1'
    expect(resumedStore.shouldSkipAlert('npm-1', 'patching')).toBe(true);
    expect(resumedStore.shouldSkipAlert('npm-2', 'patching')).toBe(true);
    expect(resumedStore.shouldSkipAlert('sonar-2', 'patching')).toBe(true);
    expect(resumedStore.shouldSkipAlert('sonar-1', 'patching')).toBe(false);

    // PR stage only runs for 'verified' alerts
    expect(resumedStore.shouldSkipAlert('npm-2', 'pr')).toBe(false);
    expect(resumedStore.shouldSkipAlert('sonar-1', 'pr')).toBe(true);
  });

  it('does not increment crashRecoveryCount when resuming an already-completed run', () => {
    const store = new CheckpointStore(statePath);
    store.loadOrCreate({
      runId: 'run-done',
      targetRepoPath: '/repos/demo',
      targetRepoGithub: 'acme/demo',
    });
    store.markStepCompleted('completed');

    const resumedStore = new CheckpointStore(statePath);
    const resumed = resumedStore.loadOrCreate({
      targetRepoPath: '/repos/demo',
      targetRepoGithub: 'acme/demo',
      resume: true,
    });

    expect(resumed.crashRecoveryCount).toBe(0);
  });

  it('enforces valid alert transitions and records patch attempts durably', () => {
    const store = new CheckpointStore(statePath);
    store.loadOrCreate({
      runId: 'run-transitions',
      targetRepoPath: '/repos/demo',
      targetRepoGithub: 'acme/demo',
    });
    store.registerDiscoveredAlerts([makeAlert('npm-10')]);

    expect(() => store.transitionAlert('missing-id', 'reachable')).toThrow(AlertNotFoundError);

    store.transitionAlert('npm-10', 'unreachable');
    expect(() => store.transitionAlert('npm-10', 'patching')).toThrow(InvalidStateTransitionError);

    store.registerDiscoveredAlerts([makeAlert('npm-11')]);
    store.transitionAlert('npm-11', 'reachable');
    store.transitionAlert('npm-11', 'patching');
    store.recordPatchAttempt('npm-11', makePatchAttempt('npm-11', 1));
    store.transitionAlert('npm-11', 'verified');
    store.transitionAlert('npm-11', 'pr_opened', {
      prUrl: 'https://github.com/acme/demo/pull/42',
    });

    const reloaded = readCheckpointFile(statePath);
    const record = reloaded.alerts['npm-11'];
    expect(record?.status).toBe('pr_opened');
    expect(record?.prUrl).toBe('https://github.com/acme/demo/pull/42');
    expect(record?.patchAttempts).toHaveLength(1);
    expect(record?.patchAttempts[0]?.commitSha).toBe('abc1234');
  });
});
