import { execFile } from 'node:child_process';
import { existsSync, mkdirSync, readdirSync, rmSync, symlinkSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { promisify } from 'node:util';
import {
  CommandSubagentRunner,
  createShellSubagentProfile,
  FileSubagentSessionStore,
  LocalSandbox,
  SubagentSupervisor,
  type SubagentRunResult,
} from '@future-agi/omega-core';
import type { TracecutConfig } from '../config.js';
import type { NightShiftLogger } from '../logger.js';
import type { CheckpointStore } from '../state/checkpoint.js';
import type { PatchAttempt, ReachabilityResult, SecurityAlert } from '../types.js';

const execFileAsync = promisify(execFile);
const TIRION_TIMEOUT_SECONDS = 300;
const GIT_TIMEOUT_MS = 30_000;
const NPM_INSTALL_TIMEOUT_MS = 180_000;
export const TIRION_SUPERVISOR_ID = 'tracecut-tirion-supervisor';

export interface GitCommandOutput {
  readonly stdout: string;
  readonly stderr: string;
  readonly exitCode: number;
}

export type GitRunner = (args: readonly string[], cwd: string) => Promise<GitCommandOutput>;

export type NpmInstallRunner = (cwd: string) => Promise<GitCommandOutput>;

export interface TirionInvocationInput {
  readonly worktreePath: string;
  readonly prompt: string;
  readonly alertId: string;
  readonly attemptNumber: number;
  readonly timeoutSeconds: number;
}

export type TirionExecutor = (input: TirionInvocationInput) => Promise<SubagentRunResult>;

export interface TirionRunnerOptions {
  readonly gitRunner?: GitRunner;
  readonly npmInstallRunner?: NpmInstallRunner;
  readonly tirionExecutor?: TirionExecutor;
  readonly supervisor?: SubagentSupervisor;
  readonly sessionStorePath?: string;
  readonly relatedAlerts?: readonly SecurityAlert[];
  readonly now?: () => string;
}

export interface TirionRunOutcome {
  readonly succeeded: boolean;
  readonly worktreePath: string;
  readonly branchName: string;
  readonly commitSha?: string;
  readonly attempts: readonly PatchAttempt[];
  readonly failureReason?: string;
}

async function defaultGitRunner(args: readonly string[], cwd: string): Promise<GitCommandOutput> {
  try {
    const { stdout, stderr } = await execFileAsync('git', [...args], {
      cwd,
      timeout: GIT_TIMEOUT_MS,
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

async function defaultNpmInstallRunner(cwd: string): Promise<GitCommandOutput> {
  try {
    const { stdout, stderr } = await execFileAsync('npm', ['install', '--legacy-peer-deps'], {
      cwd,
      timeout: NPM_INSTALL_TIMEOUT_MS,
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

function trimEdgeDashes(value: string): string {
  let start = 0;
  let end = value.length;
  while (start < end && value.charCodeAt(start) === 45) {
    start += 1;
  }
  while (end > start && value.charCodeAt(end - 1) === 45) {
    end -= 1;
  }
  return value.slice(start, end);
}

export function sanitizeAlertIdForBranch(alertId: string): string {
  const normalized = alertId.toLowerCase().replace(/[^a-z0-9._-]+/g, '-');
  return trimEdgeDashes(normalized).slice(0, 64) || 'alert';
}

export function buildWorktreePaths(
  repoPath: string,
  alertId: string,
): { worktreeDir: string; worktreePath: string; branchName: string } {
  const slug = sanitizeAlertIdForBranch(alertId);
  const worktreeDir = join(resolve(repoPath), '.worktrees');
  return {
    worktreeDir,
    worktreePath: join(worktreeDir, `fix-${slug}`),
    branchName: `tracecut/fix-${slug}`,
  };
}

async function resolveDefaultBranch(git: GitRunner, repoPath: string): Promise<string> {
  const sym = await git(['symbolic-ref', '--short', 'refs/remotes/origin/HEAD'], repoPath);
  if (sym.exitCode === 0 && sym.stdout.trim().length > 0) {
    return sym.stdout.trim().replace(/^origin\//, '');
  }
  const head = await git(['rev-parse', '--abbrev-ref', 'HEAD'], repoPath);
  if (head.exitCode === 0 && head.stdout.trim().length > 0 && head.stdout.trim() !== 'HEAD') {
    return head.stdout.trim();
  }
  for (const candidate of ['main', 'master']) {
    const check = await git(['rev-parse', '--verify', candidate], repoPath);
    if (check.exitCode === 0) return candidate;
  }
  return 'HEAD';
}

export async function removeWorktree(
  repoPath: string,
  worktreePath: string,
  branchName: string | undefined,
  git: GitRunner = defaultGitRunner,
): Promise<void> {
  await git(['worktree', 'remove', '--force', '--force', worktreePath], repoPath);
  if (existsSync(worktreePath)) {
    rmSync(worktreePath, { recursive: true, force: true });
  }
  await git(['worktree', 'prune'], repoPath);
  if (branchName) {
    await git(['branch', '-D', branchName], repoPath);
  }
}

/**
 * Removes any leftover `.worktrees/` entries left behind by an abrupt crash.
 */
export async function cleanupOrphanedWorktrees(
  repoPath: string,
  git: GitRunner = defaultGitRunner,
): Promise<string[]> {
  const worktreesRoot = join(resolve(repoPath), '.worktrees');
  const removed: string[] = [];
  if (existsSync(worktreesRoot)) {
    for (const entry of readdirSync(worktreesRoot)) {
      const fullPath = join(worktreesRoot, entry);
      await removeWorktree(repoPath, fullPath, undefined, git);
      removed.push(fullPath);
    }
  }
  await git(['worktree', 'prune'], repoPath);
  return removed;
}

async function prepareWorktree(
  repoPath: string,
  alertId: string,
  git: GitRunner,
): Promise<{ worktreePath: string; branchName: string; baseBranch: string }> {
  const { worktreeDir, worktreePath, branchName } = buildWorktreePaths(repoPath, alertId);
  mkdirSync(worktreeDir, { recursive: true });
  await removeWorktree(repoPath, worktreePath, branchName, git);

  const baseBranch = await resolveDefaultBranch(git, repoPath);
  const addResult = await git(['worktree', 'add', '-b', branchName, worktreePath, baseBranch], repoPath);
  if (addResult.exitCode !== 0) {
    throw new Error(`Failed to create git worktree at ${worktreePath}: ${addResult.stderr}`);
  }
  return { worktreePath, branchName, baseBranch };
}

async function hydrateWorktreeNodeModules(
  repoPath: string,
  worktreePath: string,
  alert: SecurityAlert,
  logger: NightShiftLogger,
  npmInstallRunner: NpmInstallRunner,
): Promise<void> {
  const worktreeNodeModules = join(worktreePath, 'node_modules');
  if (existsSync(worktreeNodeModules)) {
    return;
  }

  const repoNodeModules = join(resolve(repoPath), 'node_modules');
  if (alert.source !== 'npm_audit' && existsSync(repoNodeModules)) {
    try {
      symlinkSync(repoNodeModules, worktreeNodeModules, 'dir');
      logger.info('Linked node_modules from target repository into worktree', {
        alertId: alert.id,
        worktreePath,
      });
      return;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      logger.warn('Failed to symlink node_modules into worktree; falling back to npm install', {
        alertId: alert.id,
        worktreePath,
        error: msg,
      });
    }
  }

  if (!existsSync(join(worktreePath, 'package.json'))) {
    return;
  }

  logger.info('Hydrating worktree node_modules with npm install --legacy-peer-deps', {
    alertId: alert.id,
    worktreePath,
  });
  const installResult = await npmInstallRunner(worktreePath);
  if (installResult.exitCode !== 0) {
    logger.warn('Worktree npm install --legacy-peer-deps exited non-zero', {
      alertId: alert.id,
      worktreePath,
      exitCode: installResult.exitCode,
      stderr: installResult.stderr.slice(0, 400),
    });
  }
}

export function buildTirionFixPrompt(
  alert: SecurityAlert,
  reachability: ReachabilityResult,
  relatedAlerts: readonly SecurityAlert[] = [],
): string {
  const targetDetail = alert.source === 'npm_audit'
    ? `Package: ${alert.packageName ?? 'unknown'} (${alert.installedVersion ?? 'unknown'}, fix: ${alert.fixedVersion ?? 'patch usage'})`
    : `File: ${alert.filePath ?? 'unknown'}:${alert.line ?? 0} (Rule: ${alert.ruleKey ?? 'unknown'})`;

  const extraAdvisories = relatedAlerts.filter((a) => a.id !== alert.id);
  const groupedLine = extraAdvisories.length > 0
    ? `Grouped advisories for this package (${extraAdvisories.length + 1} total): ${[alert, ...extraAdvisories]
        .map((a) => `${a.id} [${a.severity}] ${a.title}`)
        .join('; ')}`
    : undefined;

  return [
    `Fix this proven-reachable security ${extraAdvisories.length > 0 ? 'package group' : 'alert'} (${alert.id}):`,
    `Title: ${alert.title}`,
    `Severity: ${alert.severity}`,
    targetDetail,
    ...(groupedLine ? [groupedLine] : []),
    `Reachability proof path: ${reachability.proofPath.join(' -> ')}`,
    'Requirements:',
    '1. Apply the minimal, safe security fix for ONLY this alert.',
    '2. Add a focused defensive unit/regression test verifying the safe behavior.',
    '3. Do not modify unrelated files or refactor unrelated modules.',
  ].join('\n');
}

/**
 * Creates a `SubagentSupervisor` configured for Tirion security patching.
 */
export function createTirionSupervisor(
  sessionStorePath: string = resolve(process.cwd(), 'state', 'subagent-sessions.json'),
): SubagentSupervisor {
  const runner = new CommandSubagentRunner({ defaultTimeoutMs: (TIRION_TIMEOUT_SECONDS + 15) * 1000 });
  const store = new FileSubagentSessionStore(sessionStorePath);
  return new SubagentSupervisor({
    runner,
    store,
    supervisorId: TIRION_SUPERVISOR_ID,
  });
}

function createOmegaTirionExecutor(supervisor: SubagentSupervisor): TirionExecutor {

  return async (input: TirionInvocationInput): Promise<SubagentRunResult> => {
    const profile = createShellSubagentProfile({
      id: 'tirion-patcher',
      name: 'Tirion Security Patcher',
      runtime: 'code-agent',
      command: 'tirion',
      args: [
        '--prompt',
        input.prompt,
        '--format',
        'result-json',
        '--prompt-permission-mode',
        'auto-approve-ask',
        '--timeout',
        String(input.timeoutSeconds),
      ],
      cwd: input.worktreePath,
      timeoutMs: (input.timeoutSeconds + 15) * 1000,
    });

    const session = await supervisor.start({
      task: input.prompt,
      profile,
      sandbox: new LocalSandbox(input.worktreePath),
      cwd: input.worktreePath,
      metadata: { alertId: input.alertId, attemptNumber: input.attemptNumber },
    });
    const completed = await supervisor.wait(session.id);
    if (!completed.result) {
      throw new Error(`Subagent session ${session.id} ended (${completed.status}) with no result.`);
    }
    return completed.result;
  };
}

function extractTirionSummary(stdout: string, fallback: string): string {
  const trimmed = stdout.trim();
  if (trimmed.length === 0) return fallback;
  try {
    const parsed = JSON.parse(trimmed) as { summary?: string; result?: string; message?: string };
    return parsed.summary ?? parsed.result ?? parsed.message ?? trimmed.slice(0, 300);
  } catch {
    return trimmed.slice(0, 300);
  }
}

async function commitWorktreeChanges(
  worktreePath: string,
  baseBranch: string,
  alertId: string,
  git: GitRunner,
): Promise<{ commitSha?: string; hasChanges: boolean; testAdded: boolean }> {
  const status = await git(['status', '--porcelain', '--', '.', ':!node_modules'], worktreePath);
  const dirtyLines = status.stdout.split('\n').map((l) => l.trim()).filter(Boolean);

  if (dirtyLines.length > 0) {
    await git(['add', '-A', '--', '.', ':!node_modules'], worktreePath);
    const commit = await git(['commit', '-m', `fix(security): patch ${alertId}`], worktreePath);
    if (commit.exitCode !== 0) {
      throw new Error(`git commit failed in worktree: ${commit.stderr}`);
    }
  }

  const diff = await git(['diff', '--name-only', `${baseBranch}..HEAD`], worktreePath);
  const changedFiles = diff.stdout.split('\n').map((l) => l.trim()).filter(Boolean);
  if (changedFiles.length === 0) {
    return { hasChanges: false, testAdded: false };
  }
  const testAdded = changedFiles.some((file) => /\.(test|spec)\.|tests\/|test\//i.test(file));
  const rev = await git(['rev-parse', 'HEAD'], worktreePath);
  return {
    hasChanges: true,
    testAdded,
    ...(rev.exitCode === 0 ? { commitSha: rev.stdout.trim() } : {}),
  };
}

function buildFailedAttempt(
  alertId: string,
  attemptNumber: number,
  worktreePath: string,
  branchName: string,
  startedAt: string,
  finishedAt: string,
  errorMessage: string,
): PatchAttempt {
  return {
    alertId,
    attemptNumber,
    worktreePath,
    branchName,
    startedAt,
    finishedAt,
    outcome: 'error',
    regressionTestAdded: false,
    testsPassed: false,
    sonarGatePassed: false,
    summary: `Tirion attempt ${attemptNumber} failed.`,
    errorMessage,
  };
}

async function runSingleAttempt(
  alert: SecurityAlert,
  reachability: ReachabilityResult,
  relatedAlerts: readonly SecurityAlert[],
  worktreePath: string,
  branchName: string,
  baseBranch: string,
  attemptNumber: number,
  executor: TirionExecutor,
  git: GitRunner,
  now: () => string,
): Promise<{ attempt: PatchAttempt; commitSha?: string }> {
  const startedAt = now();
  const prompt = buildTirionFixPrompt(alert, reachability, relatedAlerts);
  try {
    const result = await executor({
      worktreePath,
      prompt,
      alertId: alert.id,
      attemptNumber,
      timeoutSeconds: TIRION_TIMEOUT_SECONDS,
    });
    const finishedAt = now();
    if (result.status !== 'succeeded' || result.exitCode !== 0) {
      const reason = result.stderr.trim() || result.summary || `exit code ${result.exitCode}`;
      return { attempt: buildFailedAttempt(alert.id, attemptNumber, worktreePath, branchName, startedAt, finishedAt, reason) };
    }
    const commitInfo = await commitWorktreeChanges(worktreePath, baseBranch, alert.id, git);
    if (!commitInfo.hasChanges) {
      return { attempt: buildFailedAttempt(alert.id, attemptNumber, worktreePath, branchName, startedAt, finishedAt, 'Tirion produced no file changes in worktree.') };
    }
    return {
      ...(commitInfo.commitSha !== undefined ? { commitSha: commitInfo.commitSha } : {}),
      attempt: {
        alertId: alert.id,
        attemptNumber,
        worktreePath,
        branchName,
        startedAt,
        finishedAt,
        outcome: 'patched',
        ...(commitInfo.commitSha !== undefined ? { commitSha: commitInfo.commitSha } : {}),
        regressionTestAdded: commitInfo.testAdded,
        testsPassed: false,
        sonarGatePassed: false,
        summary: extractTirionSummary(result.stdout, 'Patch applied by Tirion.'),
      },
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return { attempt: buildFailedAttempt(alert.id, attemptNumber, worktreePath, branchName, startedAt, now(), msg) };
  }
}

/**
 * Supervises `tirion --prompt` inside an isolated git worktree with bounded retries.
 */
export async function runTirionPatch(
  config: TracecutConfig,
  alert: SecurityAlert,
  reachability: ReachabilityResult,
  checkpoint: CheckpointStore,
  logger: NightShiftLogger,
  options: TirionRunnerOptions = {},
): Promise<TirionRunOutcome> {
  const git = options.gitRunner ?? defaultGitRunner;
  const npmInstallRunner = options.npmInstallRunner ?? defaultNpmInstallRunner;
  const now = options.now ?? (() => new Date().toISOString());
  const sessionStorePath = options.sessionStorePath ?? resolve(process.cwd(), 'state', 'subagent-sessions.json');
  const relatedAlerts = options.relatedAlerts ?? [];
  const ownSupervisor = !options.tirionExecutor && !options.supervisor
    ? createTirionSupervisor(sessionStorePath)
    : undefined;

  try {
    if (ownSupervisor) {
      await ownSupervisor.sweepStaleSessions();
    }
    const activeSupervisor = options.supervisor ?? ownSupervisor;
    const executor = options.tirionExecutor ?? createOmegaTirionExecutor(activeSupervisor!);
    const maxAttempts = 1 + config.maxTirionRetries;

    const { worktreePath, branchName, baseBranch } = await prepareWorktree(config.targetRepoPath, alert.id, git);
    await hydrateWorktreeNodeModules(config.targetRepoPath, worktreePath, alert, logger, npmInstallRunner);
    const attempts: PatchAttempt[] = [];

    for (let attemptNumber = 1; attemptNumber <= maxAttempts; attemptNumber += 1) {
      logger.info('Starting Tirion patch attempt', { alertId: alert.id, attemptNumber, maxAttempts, worktreePath });
      const { attempt, commitSha } = await runSingleAttempt(
        alert, reachability, relatedAlerts, worktreePath, branchName, baseBranch, attemptNumber, executor, git, now,
      );
      attempts.push(attempt);
      checkpoint.recordPatchAttempt(alert.id, attempt);

      if (attempt.outcome === 'patched') {
        return {
          succeeded: true,
          worktreePath,
          branchName,
          ...(commitSha !== undefined ? { commitSha } : {}),
          attempts,
        };
      }
      logger.warn('Tirion patch attempt failed', { alertId: alert.id, attemptNumber, error: attempt.errorMessage });
    }

    await removeWorktree(config.targetRepoPath, worktreePath, branchName, git);
    const lastError = attempts[attempts.length - 1]?.errorMessage ?? 'Exhausted Tirion retries';
    return {
      succeeded: false,
      worktreePath,
      branchName,
      attempts,
      failureReason: lastError,
    };
  } finally {
    ownSupervisor?.dispose();
  }
}
