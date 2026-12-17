import { randomUUID } from 'node:crypto';
import {
  closeSync,
  existsSync,
  fsyncSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { dirname, resolve } from 'node:path';
import { z } from 'zod';
import type {
  AlertCheckpointRecord,
  AlertStatus,
  CheckpointState,
  PatchAttempt,
  PipelineStep,
  ReachabilityResult,
  SecurityAlert,
} from '../types.js';

const DEFAULT_CHECKPOINT_PATH = resolve(process.cwd(), 'state', 'run-state.json');

const PIPELINE_STEP_ORDER: readonly PipelineStep[] = [
  'initialized',
  'scout_npm_audit',
  'scout_sonarqube',
  'trace_reachability',
  'patch_alerts',
  'verify_gate',
  'open_prs',
  'generate_report',
  'completed',
];

const ALLOWED_TRANSITIONS: Readonly<Record<AlertStatus, readonly AlertStatus[]>> = {
  discovered: ['unreachable', 'reachable'],
  unreachable: [],
  reachable: ['patching', 'refused'],
  patching: ['patching', 'verified', 'refused'],
  verified: ['pr_opened', 'refused'],
  refused: [],
  pr_opened: [],
};

const callGraphNodeSchema = z.object({
  filePath: z.string(),
  symbolName: z.string(),
  line: z.number().int().nonnegative(),
});

const reachabilitySchema = z.object({
  alertId: z.string(),
  reachable: z.boolean(),
  confidence: z.enum(['deterministic', 'heuristic', 'unknown']),
  reason: z.string(),
  entrypoints: z.array(callGraphNodeSchema),
  callChain: z.array(callGraphNodeSchema),
  proofPath: z.array(z.string()),
  analyzedFilesCount: z.number().int().nonnegative(),
  analyzedAt: z.string(),
});

const patchAttemptSchema = z.object({
  alertId: z.string(),
  attemptNumber: z.number().int().positive(),
  worktreePath: z.string(),
  branchName: z.string(),
  startedAt: z.string(),
  finishedAt: z.string(),
  outcome: z.enum(['patched', 'tests_failed', 'gate_failed', 'error', 'skipped']),
  commitSha: z.string().optional(),
  prUrl: z.string().optional(),
  regressionTestAdded: z.boolean(),
  testsPassed: z.boolean(),
  sonarGatePassed: z.boolean(),
  summary: z.string(),
  errorMessage: z.string().optional(),
});

const securityAlertSchema = z.object({
  id: z.string().min(1),
  source: z.enum(['npm_audit', 'sonarqube']),
  severity: z.enum(['critical', 'high', 'medium', 'low', 'info']),
  title: z.string(),
  description: z.string(),
  packageName: z.string().optional(),
  installedVersion: z.string().optional(),
  fixedVersion: z.string().optional(),
  isDirectDependency: z.boolean().optional(),
  directDependents: z.array(z.string()).optional(),
  cweIds: z.array(z.string()),
  advisoryUrl: z.string().optional(),
  filePath: z.string().optional(),
  line: z.number().int().nonnegative().optional(),
  ruleKey: z.string().optional(),
  discoveredAt: z.string(),
});

const alertRecordSchema = z.object({
  alert: securityAlertSchema,
  status: z.enum([
    'discovered',
    'unreachable',
    'reachable',
    'patching',
    'verified',
    'refused',
    'pr_opened',
  ]),
  reachability: reachabilitySchema.optional(),
  patchAttempts: z.array(patchAttemptSchema),
  prUrl: z.string().optional(),
  refusalReason: z.string().optional(),
  updatedAt: z.string(),
});

const checkpointStateSchema = z.object({
  schemaVersion: z.literal(1),
  runId: z.string().min(1),
  targetRepoPath: z.string().min(1),
  targetRepoGithub: z.string().min(1),
  startedAt: z.string(),
  updatedAt: z.string(),
  lastCompletedStep: z.enum([
    'initialized',
    'scout_npm_audit',
    'scout_sonarqube',
    'trace_reachability',
    'patch_alerts',
    'verify_gate',
    'open_prs',
    'generate_report',
    'completed',
  ]),
  crashRecoveryCount: z.number().int().nonnegative(),
  alerts: z.record(z.string(), alertRecordSchema),
});

export type CheckpointStage = 'reachability' | 'patching' | 'pr';

export class CheckpointCorruptedError extends Error {
  constructor(filePath: string, reason: string) {
    super(`Corrupted checkpoint state at ${filePath}: ${reason}`);
    this.name = 'CheckpointCorruptedError';
  }
}

export class InvalidStateTransitionError extends Error {
  constructor(alertId: string, fromStatus: AlertStatus, toStatus: AlertStatus) {
    super(`Invalid transition for alert "${alertId}": ${fromStatus} -> ${toStatus}`);
    this.name = 'InvalidStateTransitionError';
  }
}

export class AlertNotFoundError extends Error {
  constructor(alertId: string) {
    super(`Alert "${alertId}" does not exist in checkpoint state`);
    this.name = 'AlertNotFoundError';
  }
}

export interface AtomicWriteHooks {
  readonly beforeRename?: (tempFilePath: string, targetFilePath: string) => void;
}

export interface CheckpointInitOptions {
  readonly targetRepoPath: string;
  readonly targetRepoGithub: string;
  readonly runId?: string;
  readonly resume?: boolean;
}

export interface TransitionDetails {
  readonly reachability?: ReachabilityResult;
  readonly refusalReason?: string;
  readonly prUrl?: string;
}

function safeUnlink(filePath: string): void {
  try {
    unlinkSync(filePath);
  } catch {
    // Best-effort temp file cleanup after a failed write
  }
}

/**
 * Persists JSON state atomically using write-to-temp + fsync + rename.
 */
export function writeStateAtomically(
  filePath: string,
  state: CheckpointState,
  hooks: AtomicWriteHooks = {},
): void {
  const targetPath = resolve(filePath);
  mkdirSync(dirname(targetPath), { recursive: true });
  const tempPath = `${targetPath}.${process.pid}.${randomUUID()}.tmp`;
  const payload = `${JSON.stringify(state, null, 2)}\n`;

  let fd: number | undefined;
  try {
    fd = openSync(tempPath, 'w', 0o600);
    writeFileSync(fd, payload, 'utf8');
    fsyncSync(fd);
    closeSync(fd);
    fd = undefined;
    hooks.beforeRename?.(tempPath, targetPath);
    renameSync(tempPath, targetPath);
  } catch (error) {
    if (fd !== undefined) {
      closeSync(fd);
    }
    safeUnlink(tempPath);
    throw error;
  }
}

/**
 * Reads and schema-validates an existing checkpoint state file from disk.
 */
export function readCheckpointFile(filePath: string): CheckpointState {
  const targetPath = resolve(filePath);
  const rawContent = readFileSync(targetPath, 'utf8');
  let parsedJson: unknown;
  try {
    parsedJson = JSON.parse(rawContent);
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    throw new CheckpointCorruptedError(targetPath, `invalid JSON (${message})`);
  }

  const validation = checkpointStateSchema.safeParse(parsedJson);
  if (!validation.success) {
    const summary = validation.error.issues
      .map((issue) => `${issue.path.join('.')}: ${issue.message}`)
      .join('; ');
    throw new CheckpointCorruptedError(targetPath, summary);
  }
  return validation.data as CheckpointState;
}

function createInitialState(options: CheckpointInitOptions): CheckpointState {
  const now = new Date().toISOString();
  return {
    schemaVersion: 1,
    runId: options.runId ?? randomUUID(),
    targetRepoPath: options.targetRepoPath,
    targetRepoGithub: options.targetRepoGithub,
    startedAt: now,
    updatedAt: now,
    lastCompletedStep: 'initialized',
    crashRecoveryCount: 0,
    alerts: {},
  };
}

function isCompletedForStage(status: AlertStatus, stage: CheckpointStage): boolean {
  if (stage === 'reachability') {
    return status !== 'discovered';
  }
  if (stage === 'patching') {
    return status !== 'reachable' && status !== 'patching';
  }
  return status !== 'verified';
}

function validateTransition(alertId: string, from: AlertStatus, to: AlertStatus): void {
  if (!ALLOWED_TRANSITIONS[from].includes(to)) {
    throw new InvalidStateTransitionError(alertId, from, to);
  }
}

function mergeRecordDetails(
  existing: AlertCheckpointRecord,
  nextStatus: AlertStatus,
  details: TransitionDetails,
  now: string,
): AlertCheckpointRecord {
  return {
    ...existing,
    status: nextStatus,
    updatedAt: now,
    ...(details.reachability !== undefined ? { reachability: details.reachability } : {}),
    ...(details.refusalReason !== undefined ? { refusalReason: details.refusalReason } : {}),
    ...(details.prUrl !== undefined ? { prUrl: details.prUrl } : {}),
  };
}

export class CheckpointStore {
  readonly filePath: string;
  private readonly hooks: AtomicWriteHooks;
  private state: CheckpointState | undefined;

  constructor(filePath: string = DEFAULT_CHECKPOINT_PATH, hooks: AtomicWriteHooks = {}) {
    this.filePath = resolve(filePath);
    this.hooks = hooks;
  }

  /**
   * Loads existing state when resuming (incrementing crashRecoveryCount if incomplete),
   * or creates a fresh checkpoint state.
   */
  loadOrCreate(options: CheckpointInitOptions): CheckpointState {
    if (options.resume && existsSync(this.filePath)) {
      const loaded = readCheckpointFile(this.filePath);
      const isIncomplete = loaded.lastCompletedStep !== 'completed';
      const nextState: CheckpointState = isIncomplete
        ? {
            ...loaded,
            crashRecoveryCount: loaded.crashRecoveryCount + 1,
            updatedAt: new Date().toISOString(),
          }
        : loaded;
      this.state = nextState;
      if (isIncomplete) {
        this.persist();
      }
      return nextState;
    }

    const fresh = createInitialState(options);
    this.state = fresh;
    this.persist();
    return fresh;
  }

  getState(): CheckpointState {
    if (this.state === undefined) {
      throw new Error('CheckpointStore has not been initialized; call loadOrCreate() first.');
    }
    return this.state;
  }

  shouldSkipStep(step: PipelineStep): boolean {
    const currentIndex = PIPELINE_STEP_ORDER.indexOf(this.getState().lastCompletedStep);
    const targetIndex = PIPELINE_STEP_ORDER.indexOf(step);
    return currentIndex >= targetIndex;
  }

  shouldSkipAlert(alertId: string, stage: CheckpointStage): boolean {
    const record = this.getState().alerts[alertId];
    if (record === undefined) {
      return false;
    }
    return isCompletedForStage(record.status, stage);
  }

  /**
   * Registers newly discovered alerts without overwriting records that already progressed.
   */
  registerDiscoveredAlerts(alerts: readonly SecurityAlert[]): number {
    const current = this.getState();
    const now = new Date().toISOString();
    const nextAlerts: Record<string, AlertCheckpointRecord> = { ...current.alerts };
    let addedCount = 0;

    for (const alert of alerts) {
      if (nextAlerts[alert.id] !== undefined) {
        continue;
      }
      nextAlerts[alert.id] = {
        alert,
        status: 'discovered',
        patchAttempts: [],
        updatedAt: now,
      };
      addedCount += 1;
    }

    if (addedCount > 0) {
      this.state = { ...current, alerts: nextAlerts, updatedAt: now };
      this.persist();
    }
    return addedCount;
  }

  transitionAlert(
    alertId: string,
    nextStatus: AlertStatus,
    details: TransitionDetails = {},
  ): AlertCheckpointRecord {
    const current = this.getState();
    const existing = current.alerts[alertId];
    if (existing === undefined) {
      throw new AlertNotFoundError(alertId);
    }

    validateTransition(alertId, existing.status, nextStatus);
    const now = new Date().toISOString();
    const updatedRecord = mergeRecordDetails(existing, nextStatus, details, now);

    this.state = {
      ...current,
      updatedAt: now,
      alerts: { ...current.alerts, [alertId]: updatedRecord },
    };
    this.persist();
    return updatedRecord;
  }

  recordPatchAttempt(alertId: string, attempt: PatchAttempt): AlertCheckpointRecord {
    const current = this.getState();
    const existing = current.alerts[alertId];
    if (existing === undefined) {
      throw new AlertNotFoundError(alertId);
    }

    const now = new Date().toISOString();
    const updatedRecord: AlertCheckpointRecord = {
      ...existing,
      patchAttempts: [...existing.patchAttempts, attempt],
      updatedAt: now,
    };

    this.state = {
      ...current,
      updatedAt: now,
      alerts: { ...current.alerts, [alertId]: updatedRecord },
    };
    this.persist();
    return updatedRecord;
  }

  markStepCompleted(step: PipelineStep): CheckpointState {
    const current = this.getState();
    const now = new Date().toISOString();
    this.state = {
      ...current,
      lastCompletedStep: step,
      updatedAt: now,
    };
    this.persist();
    return this.state;
  }

  private persist(): void {
    writeStateAtomically(this.filePath, this.getState(), this.hooks);
  }
}
