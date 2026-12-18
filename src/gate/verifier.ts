import { execFile } from 'node:child_process';
import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { promisify } from 'node:util';
import type { TracecutConfig } from '../config.js';
import type { NightShiftLogger } from '../logger.js';
import { runNpmAudit, type AuditCommandRunner } from '../scout/npmAudit.js';
import type { FetchLike } from '../scout/sonarClient.js';
import type { CheckpointStore } from '../state/checkpoint.js';
import { analyzeReachabilityBatch } from '../tracer/reachability.js';
import type { ReachabilityResult, SecurityAlert } from '../types.js';
import { removeWorktree, type GitRunner } from '../workers/tirionRunner.js';

const execFileAsync = promisify(execFile);
const DEFAULT_SONAR_BASE_URL = 'https://sonarcloud.io';
const TEST_TIMEOUT_MS = 180_000;

export interface ProcessResult {
  readonly stdout: string;
  readonly stderr: string;
  readonly exitCode: number;
}

export type ExecCommandFn = (
  command: string,
  args: readonly string[],
  cwd: string,
) => Promise<ProcessResult>;

export interface VerifyOptions {
  readonly execCommand?: ExecCommandFn;
  readonly gitRunner?: GitRunner;
  readonly npmAuditRunner?: AuditCommandRunner;
  readonly fetchFn?: FetchLike;
  readonly sonarBaseUrl?: string;
}

export interface VerificationResult {
  readonly alertId: string;
  readonly verified: boolean;
  readonly testsPassed: boolean;
  readonly gatePassed: boolean;
  readonly prOpened: boolean;
  readonly prUrl?: string;
  readonly refusalReason?: string;
  readonly testSummary: string;
}

async function defaultExecCommand(
  command: string,
  args: readonly string[],
  cwd: string,
): Promise<ProcessResult> {
  try {
    const { stdout, stderr } = await execFileAsync(command, [...args], {
      cwd,
      timeout: TEST_TIMEOUT_MS,
      maxBuffer: 10 * 1024 * 1024,
    });
    return { stdout, stderr, exitCode: 0 };
  } catch (err: unknown) {
    const execErr = err as { stdout?: string; stderr?: string; code?: number; message?: string };
    return {
      stdout: execErr.stdout ?? '',
      stderr: execErr.stderr ?? execErr.message ?? String(err),
      exitCode: typeof execErr.code === 'number' ? execErr.code : 1,
    };
  }
}

async function runTargetTests(
  worktreePath: string,
  execFn: ExecCommandFn,
): Promise<{ passed: boolean; summary: string }> {
  const result = await execFn('npm', ['test'], worktreePath);
  const combined = `${result.stdout}\n${result.stderr}`.trim();
  const tail = combined.slice(-600);
  if (result.exitCode !== 0) {
    return {
      passed: false,
      summary: `npm test failed (exit ${result.exitCode}): ${tail || 'no output'}`,
    };
  }
  return {
    passed: true,
    summary: tail || 'npm test passed with exit code 0.',
  };
}

async function verifyNpmAdvisoryOrReachability(
  alert: SecurityAlert,
  worktreePath: string,
  auditRunner?: AuditCommandRunner,
): Promise<{ ok: boolean; reason: string }> {
  const [postReachability] = analyzeReachabilityBatch(worktreePath, [alert]);
  if (postReachability && !postReachability.reachable) {
    return { ok: true, reason: 'Vulnerable package path is no longer reachable.' };
  }

  const lockfileExists = existsSync(join(worktreePath, 'package-lock.json'));
  if (!lockfileExists && !auditRunner) {
    return {
      ok: false,
      reason: `Alert ${alert.id} remains reachable and no package-lock.json exists to verify upgrade.`,
    };
  }

  try {
    const remaining = await runNpmAudit(
      worktreePath,
      auditRunner ? { runCommand: auditRunner } : {},
    );
    const stillFlagged = remaining.some((a) => a.id === alert.id);
    if (stillFlagged) {
      return {
        ok: false,
        reason: `Advisory ${alert.id} is still reported by npm audit and remains reachable.`,
      };
    }
    return { ok: true, reason: `Advisory ${alert.id} resolved in npm audit.` };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return { ok: false, reason: `npm audit verification failed: ${msg}` };
  }
}

async function checkSonarQualityGate(
  config: TracecutConfig,
  fetchFn: FetchLike,
  baseUrl: string,
): Promise<{ ok: boolean; reason: string }> {
  const url = `${baseUrl}/api/qualitygates/project_status?projectKey=${encodeURIComponent(config.sonarProjectKey)}`;
  const res = await fetchFn(url, {
    method: 'GET',
    headers: { Authorization: `Bearer ${config.sonarToken}`, Accept: 'application/json' },
  });
  if (!res.ok) {
    return { ok: false, reason: `SonarQube Quality Gate check failed (${res.status} ${res.statusText}).` };
  }
  const data = (await res.json()) as {
    projectStatus?: {
      status?: string;
      conditions?: readonly { metricKey?: string; status?: string; actualValue?: string }[];
    };
  };
  const status = data.projectStatus?.status ?? 'UNKNOWN';
  if (status === 'ERROR') {
    const failed = (data.projectStatus?.conditions ?? [])
      .filter((c) => c.status === 'ERROR')
      .map((c) => `${c.metricKey}=${c.actualValue}`)
      .join(', ');
    return { ok: false, reason: `SonarQube Quality Gate status is ERROR (${failed || 'failed conditions'}).` };
  }
  return { ok: true, reason: `SonarQube Quality Gate status: ${status}` };
}

async function verifySonarPatch(
  config: TracecutConfig,
  alert: SecurityAlert,
  worktreePath: string,
  execFn: ExecCommandFn,
  fetchFn: FetchLike,
  baseUrl: string,
): Promise<{ ok: boolean; reason: string }> {
  const gate = await checkSonarQualityGate(config, fetchFn, baseUrl);
  if (!gate.ok) {
    return gate;
  }
  if (!alert.filePath) {
    return gate;
  }
  const diff = await execFn('git', ['diff', '--name-only', 'HEAD~1..HEAD'], worktreePath);
  const changed = diff.stdout.split('\n').map((s) => s.trim()).filter(Boolean);
  const normalizedTarget = alert.filePath.replace(/^\.\//, '');
  if (!changed.includes(normalizedTarget)) {
    return {
      ok: false,
      reason: `Flagged file "${normalizedTarget}" was not modified by the patch commit.`,
    };
  }
  return gate;
}

async function findExistingPrUrl(
  repoSlug: string,
  branchName: string,
  execFn: ExecCommandFn,
  cwd: string,
): Promise<string | undefined> {
  const res = await execFn(
    'gh',
    ['pr', 'list', '--repo', repoSlug, '--head', branchName, '--state', 'all', '--json', 'number,url'],
    cwd,
  );
  if (res.exitCode !== 0 || res.stdout.trim().length === 0) {
    return undefined;
  }
  try {
    const items = JSON.parse(res.stdout) as readonly { url?: string }[];
    return items[0]?.url;
  } catch {
    return undefined;
  }
}

function buildPrBody(
  alert: SecurityAlert,
  reachability: ReachabilityResult,
  testSummary: string,
): string {
  return [
    `## Security Fix: \`${alert.id}\``,
    '',
    `- **Source**: \`${alert.source}\``,
    `- **Severity**: \`${alert.severity}\``,
    `- **Summary**: ${alert.title}`,
    '',
    '### Reachability Proof Path',
    '```',
    reachability.proofPath.join(' -> ') || 'Direct entry point',
    '```',
    '',
    '### Deterministic Test Verification',
    '```',
    testSummary,
    '```',
    '',
    '_Generated by Tracecut overnight security crew._',
  ].join('\n');
}

async function pushAndOpenPr(
  config: TracecutConfig,
  alert: SecurityAlert,
  reachability: ReachabilityResult,
  branchName: string,
  worktreePath: string,
  testSummary: string,
  execFn: ExecCommandFn,
  logger: NightShiftLogger,
): Promise<string> {
  const existingUrl = await findExistingPrUrl(
    config.targetRepoGithub,
    branchName,
    execFn,
    worktreePath,
  );
  if (existingUrl) {
    logger.info('Existing PR already open for branch; skipping duplicate creation', {
      alertId: alert.id,
      branchName,
      prUrl: existingUrl,
    });
    return existingUrl;
  }

  const pushRes = await execFn('git', ['push', '-u', 'origin', branchName], worktreePath);
  if (pushRes.exitCode !== 0) {
    throw new Error(`git push failed: ${pushRes.stderr || pushRes.stdout}`);
  }

  const title = `fix(security): resolve ${alert.id}`;
  const body = buildPrBody(alert, reachability, testSummary);
  const prRes = await execFn(
    'gh',
    ['pr', 'create', '--repo', config.targetRepoGithub, '--head', branchName, '--title', title, '--body', body],
    worktreePath,
  );
  if (prRes.exitCode !== 0) {
    throw new Error(`gh pr create failed: ${prRes.stderr || prRes.stdout}`);
  }
  return prRes.stdout.trim();
}

function markRefused(
  checkpoint: CheckpointStore,
  logger: NightShiftLogger,
  alertId: string,
  reason: string,
  testsPassed: boolean,
  gatePassed: boolean,
  testSummary: string,
): VerificationResult {
  checkpoint.transitionAlert(alertId, 'refused', { refusalReason: reason });
  logger.warn('Alert patch refused by deterministic gate', { alertId, reason });
  return {
    alertId,
    verified: false,
    testsPassed,
    gatePassed,
    prOpened: false,
    refusalReason: reason,
    testSummary,
  };
}

/**
 * Idempotently opens (or reuses) a PR for an already-verified branch after a pre-checkpoint crash.
 */
export async function ensurePrForVerifiedAlert(
  config: TracecutConfig,
  alert: SecurityAlert,
  reachability: ReachabilityResult,
  branchName: string,
  checkpoint: CheckpointStore,
  logger: NightShiftLogger,
  options: VerifyOptions = {},
): Promise<string | undefined> {
  if (!config.openPrs) return undefined;
  const execFn = options.execCommand ?? defaultExecCommand;
  const prUrl = await pushAndOpenPr(
    config,
    alert,
    reachability,
    branchName,
    config.targetRepoPath,
    'Previously verified; resumed PR check.',
    execFn,
    logger,
  );
  checkpoint.transitionAlert(alert.id, 'pr_opened', { prUrl });
  return prUrl;
}

function trimTrailingSlashes(url: string): string {
  let end = url.length;
  while (end > 0 && url.charCodeAt(end - 1) === 47) {
    end -= 1;
  }
  return url.slice(0, end);
}

/**
 * Runs deterministic tests, advisory/Sonar gate checks, and idempotent PR creation.
 */
export async function verifyAndPublishPatch(
  config: TracecutConfig,
  alert: SecurityAlert,
  reachability: ReachabilityResult,
  worktreePath: string,
  branchName: string,
  checkpoint: CheckpointStore,
  logger: NightShiftLogger,
  options: VerifyOptions = {},
): Promise<VerificationResult> {
  const execFn = options.execCommand ?? defaultExecCommand;
  const fetchFn = options.fetchFn ?? fetch;
  const baseUrl = trimTrailingSlashes(options.sonarBaseUrl ?? DEFAULT_SONAR_BASE_URL);

  const testResult = await runTargetTests(worktreePath, execFn);
  if (!testResult.passed) {
    await removeWorktree(config.targetRepoPath, worktreePath, branchName, options.gitRunner);
    return markRefused(checkpoint, logger, alert.id, testResult.summary, false, false, testResult.summary);
  }

  const gateCheck = alert.source === 'npm_audit'
    ? await verifyNpmAdvisoryOrReachability(alert, worktreePath, options.npmAuditRunner)
    : await verifySonarPatch(config, alert, worktreePath, execFn, fetchFn, baseUrl);

  if (!gateCheck.ok) {
    await removeWorktree(config.targetRepoPath, worktreePath, branchName, options.gitRunner);
    return markRefused(checkpoint, logger, alert.id, gateCheck.reason, true, false, testResult.summary);
  }

  checkpoint.transitionAlert(alert.id, 'verified');
  let prUrl: string | undefined;

  if (config.openPrs) {
    try {
      prUrl = await pushAndOpenPr(config, alert, reachability, branchName, worktreePath, testResult.summary, execFn, logger);
      checkpoint.transitionAlert(alert.id, 'pr_opened', { prUrl });
      logger.info('Opened verified security PR', { alertId: alert.id, prUrl });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      await removeWorktree(config.targetRepoPath, worktreePath, branchName, options.gitRunner);
      return markRefused(checkpoint, logger, alert.id, `PR creation failed: ${msg}`, true, true, testResult.summary);
    }
  }

  await removeWorktree(config.targetRepoPath, worktreePath, undefined, options.gitRunner);
  return {
    alertId: alert.id,
    verified: true,
    testsPassed: true,
    gatePassed: true,
    prOpened: prUrl !== undefined,
    ...(prUrl !== undefined ? { prUrl } : {}),
    testSummary: testResult.summary,
  };
}
