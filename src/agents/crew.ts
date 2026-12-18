import { existsSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import {
  createWorkflowCheckpointer,
  defineWorkflow,
  FileOmegaDurableTaskJournalStore,
  FileWorkflowRunStore,
  inputStep,
  outputStep,
  toolStep,
  type SubagentSupervisor,
} from '@future-agi/omega-core';
import { FileMemoryStore } from '@future-agi/omega-memory';
import {
  agent,
  createOmega,
  tool,
  type OmegaAgent,
} from '@future-agi/omega-sdk';
import type { TracecutConfig } from '../config.js';
import {
  ensurePrForVerifiedAlert,
  verifyAndPublishPatch,
  type VerificationResult,
  type VerifyOptions,
} from '../gate/verifier.js';
import { createLogger, type NightShiftLogger } from '../logger.js';
import { generateMorningReport, type MorningReportOptions } from '../report/morningReport.js';
import { runNpmAudit, type NpmAuditOptions } from '../scout/npmAudit.js';
import { fetchSonarAlerts, type SonarClientOptions } from '../scout/sonarClient.js';
import { CheckpointStore } from '../state/checkpoint.js';
import { analyzeAlertWithGraph, buildRepoCallGraph } from '../tracer/reachability.js';
import type {
  AlertCheckpointRecord,
  AlertSeverity,
  CheckpointState,
  MorningReportSummary,
  SecurityAlert,
} from '../types.js';
import {
  buildWorktreePaths,
  cleanupOrphanedWorktrees,
  createTirionSupervisor,
  runTirionPatch,
  type GitRunner,
  type TirionRunnerOptions,
} from '../workers/tirionRunner.js';

export interface PatchedCandidate {
  readonly alertId: string;
  readonly groupedAlertIds: readonly string[];
  readonly worktreePath: string;
  readonly branchName: string;
}

export interface PrioritizedPatchTask {
  readonly primary: AlertCheckpointRecord;
  readonly records: readonly AlertCheckpointRecord[];
  readonly priorityTier: number;
  readonly maxSeverityRank: number;
}

export type ReportGeneratorFn = (
  state: CheckpointState,
  config: TracecutConfig,
) => Promise<MorningReportSummary> | MorningReportSummary;

export interface CrewDependencies {
  readonly stateFilePath?: string;
  readonly workflowStorePath?: string;
  readonly memoryStorePath?: string;
  readonly logger?: NightShiftLogger;
  readonly npmAuditOptions?: NpmAuditOptions;
  readonly sonarOptions?: SonarClientOptions;
  readonly tirionOptions?: TirionRunnerOptions;
  readonly verifyOptions?: VerifyOptions;
  readonly gitRunner?: GitRunner;
  readonly morningReportOptions?: MorningReportOptions;
  readonly reportGenerator?: ReportGeneratorFn;
  readonly sleepFn?: (ms: number, signal?: AbortSignal) => Promise<void>;
  readonly onAlertTraced?: (alertId: string, tracedCount: number) => void;
}

export interface SweepOptions {
  readonly resume?: boolean;
  readonly signal?: AbortSignal;
}

async function recordAgentMemory(
  memory: FileMemoryStore,
  agentId: string,
  workspaceId: string,
  content: string,
  tags: readonly string[],
): Promise<void> {
  await memory.put({
    kind: 'episodic',
    scope: 'agent',
    agentId,
    workspaceId,
    content,
    tags: [...tags],
    importance: 0.8,
  });
}

async function executeScoutPhase(
  config: TracecutConfig,
  checkpoint: CheckpointStore,
  memory: FileMemoryStore,
  logger: NightShiftLogger,
  deps: CrewDependencies,
): Promise<{ discoveredCount: number }> {
  const discovered: SecurityAlert[] = [];

  if (!checkpoint.shouldSkipStep('scout_npm_audit')) {
    const npmAlerts = await runNpmAudit(config.targetRepoPath, deps.npmAuditOptions);
    discovered.push(...npmAlerts);
    checkpoint.registerDiscoveredAlerts(npmAlerts);
    checkpoint.markStepCompleted('scout_npm_audit');
    logger.info('ScoutAgent completed npm audit', { count: npmAlerts.length });
  }

  if (!checkpoint.shouldSkipStep('scout_sonarqube')) {
    const sonarAlerts = await fetchSonarAlerts(config, deps.sonarOptions);
    discovered.push(...sonarAlerts);
    checkpoint.registerDiscoveredAlerts(sonarAlerts);
    checkpoint.markStepCompleted('scout_sonarqube');
    logger.info('ScoutAgent completed SonarQube scan', { count: sonarAlerts.length });
  }

  await recordAgentMemory(
    memory,
    'scout-agent',
    config.targetRepoGithub,
    `Scouted ${discovered.length} new alerts; total tracked: ${Object.keys(checkpoint.getState().alerts).length}`,
    ['scout', 'discovery'],
  );
  return { discoveredCount: discovered.length };
}

async function executeTracerPhase(
  config: TracecutConfig,
  checkpoint: CheckpointStore,
  memory: FileMemoryStore,
  logger: NightShiftLogger,
  deps: CrewDependencies,
): Promise<{ reachableCount: number; unreachableCount: number }> {
  if (checkpoint.shouldSkipStep('trace_reachability')) {
    return { reachableCount: 0, unreachableCount: 0 };
  }

  const allRecords = Object.values(checkpoint.getState().alerts);
  const pending: SecurityAlert[] = [];
  for (const rec of allRecords) {
    if (checkpoint.shouldSkipAlert(rec.alert.id, 'reachability')) {
      logger.info('Skipping already-traced alert from checkpoint', {
        alertId: rec.alert.id,
        status: rec.status,
      });
    } else {
      pending.push(rec.alert);
    }
  }

  const graph = pending.length > 0 ? buildRepoCallGraph(config.targetRepoPath) : undefined;
  let reachableCount = 0;
  let unreachableCount = 0;

  for (let i = 0; i < pending.length; i += 1) {
    const alert = pending[i]!;
    const res = analyzeAlertWithGraph(alert, graph!);
    const nextStatus = res.reachable ? 'reachable' : 'unreachable';
    checkpoint.transitionAlert(res.alertId, nextStatus, { reachability: res });
    if (res.reachable) reachableCount += 1;
    else unreachableCount += 1;
    logger.info('Traced alert reachability', { alertId: alert.id, reachable: res.reachable });
    deps.onAlertTraced?.(alert.id, i + 1);
  }

  checkpoint.markStepCompleted('trace_reachability');
  logger.info('TracerAgent completed reachability analysis', { reachableCount, unreachableCount });
  await recordAgentMemory(
    memory,
    'tracer-agent',
    config.targetRepoGithub,
    `Reachability: ${reachableCount} reachable, ${unreachableCount} unreachable noise eliminated`,
    ['tracer', 'reachability'],
  );
  return { reachableCount, unreachableCount };
}

const SEVERITY_RANK: Readonly<Record<AlertSeverity, number>> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
};

function isSonarTypeScriptAlert(alert: SecurityAlert): boolean {
  if (alert.source !== 'sonarqube') return false;
  return (
    alert.id.startsWith('sonar:typescript:') ||
    (alert.ruleKey?.startsWith('typescript:') ?? false) ||
    /\.(ts|tsx)$/i.test(alert.filePath ?? '')
  );
}

function getPatchPriorityTier(alert: SecurityAlert): number {
  if (isSonarTypeScriptAlert(alert)) return 0;
  if (alert.source === 'sonarqube') return 1;
  return 2;
}

/**
 * Deduplicates reachable `npm_audit` alerts by package name, prioritizes Sonar
 * TypeScript alerts first then highest-severity npm packages, and caps to `maxPatchesPerSweep`.
 */
export function selectPatchTasks(
  records: readonly AlertCheckpointRecord[],
  maxPatchesPerSweep: number,
): PrioritizedPatchTask[] {
  const reachable = records.filter((rec) => rec.reachability !== undefined);
  const tasks: PrioritizedPatchTask[] = [];
  const npmByPackage = new Map<string, AlertCheckpointRecord[]>();

  for (const rec of reachable) {
    if (rec.alert.source === 'npm_audit') {
      const pkgKey = (rec.alert.packageName ?? rec.alert.id).trim().toLowerCase();
      const bucket = npmByPackage.get(pkgKey);
      if (bucket) {
        bucket.push(rec);
      } else {
        npmByPackage.set(pkgKey, [rec]);
      }
    } else {
      tasks.push({
        primary: rec,
        records: [rec],
        priorityTier: getPatchPriorityTier(rec.alert),
        maxSeverityRank: SEVERITY_RANK[rec.alert.severity],
      });
    }
  }

  for (const group of npmByPackage.values()) {
    const sortedGroup = [...group].sort((a, b) => {
      const sevDiff = SEVERITY_RANK[b.alert.severity] - SEVERITY_RANK[a.alert.severity];
      if (sevDiff !== 0) return sevDiff;
      return a.alert.id.localeCompare(b.alert.id);
    });
    const primary = sortedGroup[0]!;
    tasks.push({
      primary,
      records: sortedGroup,
      priorityTier: getPatchPriorityTier(primary.alert),
      maxSeverityRank: SEVERITY_RANK[primary.alert.severity],
    });
  }

  tasks.sort((a, b) => {
    if (a.priorityTier !== b.priorityTier) return a.priorityTier - b.priorityTier;
    if (a.maxSeverityRank !== b.maxSeverityRank) return b.maxSeverityRank - a.maxSeverityRank;
    const directDiff =
      (b.primary.alert.isDirectDependency ? 1 : 0) - (a.primary.alert.isDirectDependency ? 1 : 0);
    if (directDiff !== 0) return directDiff;
    return a.primary.alert.id.localeCompare(b.primary.alert.id);
  });

  return tasks.slice(0, Math.max(0, maxPatchesPerSweep));
}

async function executePatcherPhase(
  config: TracecutConfig,
  checkpoint: CheckpointStore,
  memory: FileMemoryStore,
  logger: NightShiftLogger,
  deps: CrewDependencies,
): Promise<PatchedCandidate[]> {
  const candidates: PatchedCandidate[] = [];
  const records = Object.values(checkpoint.getState().alerts).filter(
    (rec) => !checkpoint.shouldSkipAlert(rec.alert.id, 'patching'),
  );
  const selectedTasks = selectPatchTasks(records, config.maxPatchesPerSweep);

  logger.info('Selected prioritized patch tasks for sweep', {
    reachablePendingCount: records.length,
    selectedTaskCount: selectedTasks.length,
    maxPatchesPerSweep: config.maxPatchesPerSweep,
    selectedAlertIds: selectedTasks.map((t) => t.primary.alert.id),
  });

  for (const task of selectedTasks) {
    const primary = task.primary;
    if (!primary.reachability) continue;

    for (const member of task.records) {
      if (member.status === 'reachable') {
        checkpoint.transitionAlert(member.alert.id, 'patching');
      }
    }

    const groupedAlerts = task.records.map((r) => r.alert);
    const outcome = await runTirionPatch(
      config,
      primary.alert,
      primary.reachability,
      checkpoint,
      logger.child('patcher'),
      {
        ...deps.tirionOptions,
        relatedAlerts: groupedAlerts,
      },
    );
    if (outcome.succeeded) {
      candidates.push({
        alertId: primary.alert.id,
        groupedAlertIds: task.records.map((r) => r.alert.id),
        worktreePath: outcome.worktreePath,
        branchName: outcome.branchName,
      });
    } else {
      const refusalReason = outcome.failureReason ?? 'Tirion failed to produce a patch';
      for (const member of task.records) {
        checkpoint.transitionAlert(member.alert.id, 'refused', { refusalReason });
      }
    }
  }

  checkpoint.markStepCompleted('patch_alerts');
  await recordAgentMemory(
    memory,
    'patcher-agent',
    config.targetRepoGithub,
    `Patched ${candidates.length} grouped task(s) out of ${selectedTasks.length} selected (${records.length} reachable pending)`,
    ['patcher', 'tirion'],
  );
  return candidates;
}

async function executeGatekeeperPhase(
  config: TracecutConfig,
  candidates: readonly PatchedCandidate[],
  checkpoint: CheckpointStore,
  memory: FileMemoryStore,
  logger: NightShiftLogger,
  deps: CrewDependencies,
): Promise<MorningReportSummary> {
  const results: VerificationResult[] = [];

  for (const candidate of candidates) {
    const rec = checkpoint.getState().alerts[candidate.alertId];
    if (!rec || !rec.reachability) continue;
    const verified = await verifyAndPublishPatch(
      config,
      rec.alert,
      rec.reachability,
      candidate.worktreePath,
      candidate.branchName,
      checkpoint,
      logger.child('gatekeeper'),
      deps.verifyOptions,
    );
    results.push(verified);

    for (const siblingId of candidate.groupedAlertIds) {
      if (siblingId === candidate.alertId) continue;
      if (verified.verified) {
        checkpoint.transitionAlert(siblingId, 'verified');
        if (verified.prOpened && verified.prUrl) {
          checkpoint.transitionAlert(siblingId, 'pr_opened', { prUrl: verified.prUrl });
        }
      } else {
        checkpoint.transitionAlert(siblingId, 'refused', {
          refusalReason: verified.refusalReason ?? 'Grouped verification failed',
        });
      }
    }
  }

  checkpoint.markStepCompleted('verify_gate');
  if (config.openPrs) {
    const pendingPrRecords = Object.values(checkpoint.getState().alerts).filter(
      (rec) => !checkpoint.shouldSkipAlert(rec.alert.id, 'pr'),
    );
    for (const rec of pendingPrRecords) {
      if (!rec.reachability) continue;
      const { branchName } = buildWorktreePaths(config.targetRepoPath, rec.alert.id);
      await ensurePrForVerifiedAlert(
        config,
        rec.alert,
        rec.reachability,
        branchName,
        checkpoint,
        logger.child('gatekeeper'),
        deps.verifyOptions,
      );
    }
  }
  checkpoint.markStepCompleted('open_prs');

  const generator = deps.reportGenerator
    ?? ((s: CheckpointState, c: TracecutConfig) => generateMorningReport(s, c, deps.morningReportOptions));
  const summary = await generator(checkpoint.getState(), config);
  checkpoint.markStepCompleted('generate_report');
  checkpoint.markStepCompleted('completed');

  await recordAgentMemory(
    memory,
    'gatekeeper-agent',
    config.targetRepoGithub,
    `Verified ${results.filter((r) => r.verified).length}/${results.length} patches; PRs opened: ${summary.totals.prOpened}`,
    ['gatekeeper', 'verification'],
  );
  return summary;
}

function createCrewAgents(tools: {
  scoutTool: ReturnType<typeof tool>;
  traceTool: ReturnType<typeof tool>;
  patchTool: ReturnType<typeof tool>;
  verifyTool: ReturnType<typeof tool>;
}): readonly OmegaAgent[] {
  return [
    agent({
      id: 'scout-agent',
      name: 'ScoutAgent',
      instructions: 'Discover real security advisories from npm audit and SonarQube Cloud, skipping checkpointed IDs.',
      tools: [tools.scoutTool],
    }),
    agent({
      id: 'tracer-agent',
      name: 'TracerAgent',
      instructions: 'Build deterministic TypeScript call-graph reachability proofs for discovered alerts.',
      tools: [tools.traceTool],
    }),
    agent({
      id: 'patcher-agent',
      name: 'PatcherAgent',
      instructions: 'Delegate proven-reachable alerts to supervised Tirion workers in isolated git worktrees.',
      tools: [tools.patchTool],
    }),
    agent({
      id: 'gatekeeper-agent',
      name: 'GatekeeperAgent',
      instructions: 'Verify patches against target tests and SonarQube gates, open idempotent PRs, or refuse honestly.',
      tools: [tools.verifyTool],
    }),
  ];
}

function buildNightShiftRunner(
  config: TracecutConfig,
  checkpoint: CheckpointStore,
  memory: FileMemoryStore,
  logger: NightShiftLogger,
  journalPath: string,
  deps: CrewDependencies,
) {
  let patchedCandidates: PatchedCandidate[] = [];
  let reportSummary: MorningReportSummary | undefined;

  const scoutTool = tool({
    name: 'scout_alerts',
    description: 'Discover npm audit and SonarQube alerts.',
    inputSchema: { type: 'object', additionalProperties: true },
    execute: async () => executeScoutPhase(config, checkpoint, memory, logger, deps),
  });
  const traceTool = tool({
    name: 'trace_reachability',
    description: 'Compute deterministic call-graph reachability.',
    inputSchema: { type: 'object', additionalProperties: true },
    execute: async () => executeTracerPhase(config, checkpoint, memory, logger, deps),
  });
  const patchTool = tool({
    name: 'patch_reachable_alerts',
    description: 'Supervise Tirion workers to patch reachable alerts.',
    inputSchema: { type: 'object', additionalProperties: true },
    execute: async () => {
      patchedCandidates = await executePatcherPhase(config, checkpoint, memory, logger, deps);
      return { candidateCount: patchedCandidates.length };
    },
  });
  const verifyTool = tool({
    name: 'verify_and_report',
    description: 'Run deterministic gatekeeper verification and morning report.',
    inputSchema: { type: 'object', additionalProperties: true },
    execute: async () => {
      reportSummary = await executeGatekeeperPhase(config, patchedCandidates, checkpoint, memory, logger, deps);
      return { verified: reportSummary.totals.verified, prOpened: reportSummary.totals.prOpened };
    },
  });

  const state = checkpoint.getState();
  const agents = createCrewAgents({ scoutTool, traceTool, patchTool, verifyTool });
  const app = createOmega({
    agents: [...agents],
    tools: [scoutTool, traceTool, patchTool, verifyTool],
    journal: {
      store: new FileOmegaDurableTaskJournalStore(journalPath),
      runId: state.runId,
      epochId: `recovery-${state.crashRecoveryCount}`,
    },
  });
  const workflow = defineWorkflow({
    name: 'tracecut-night-shift',
    steps: [
      inputStep('start'),
      toolStep('scout', scoutTool, { arguments: {} }),
      toolStep('trace', traceTool, { arguments: {} }),
      toolStep('patch', patchTool, { arguments: {} }),
      toolStep('verify', verifyTool, { arguments: {} }),
      outputStep('finish'),
    ],
  });
  return { app, workflow, getSummary: () => reportSummary };
}

/**
 * Executes a single crash-safe Omega 4-agent night-shift sweep.
 */
export async function runNightShiftSweep(
  config: TracecutConfig,
  deps: CrewDependencies = {},
  sweepOptions: SweepOptions = {},
): Promise<MorningReportSummary> {
  const statePath = deps.stateFilePath ?? resolve(process.cwd(), 'state', 'run-state.json');
  const workflowPath = deps.workflowStorePath ?? resolve(process.cwd(), 'state', 'omega-workflow-runs.json');
  const memoryPath = deps.memoryStorePath ?? resolve(process.cwd(), 'state', 'omega-memory.json');
  const sessionStorePath = deps.tirionOptions?.sessionStorePath ?? join(dirname(statePath), 'subagent-sessions.json');

  const checkpoint = new CheckpointStore(statePath);
  const initialState = checkpoint.loadOrCreate({
    targetRepoPath: config.targetRepoPath,
    targetRepoGithub: config.targetRepoGithub,
    resume: Boolean(sweepOptions.resume),
  });

  const logger = (deps.logger ?? createLogger({ runId: initialState.runId })).child('crew');
  let ownSupervisor: SubagentSupervisor | undefined;

  try {
    if (!deps.tirionOptions?.tirionExecutor && !deps.tirionOptions?.supervisor) {
      ownSupervisor = createTirionSupervisor(sessionStorePath);
    }
    const activeSupervisor = deps.tirionOptions?.supervisor ?? ownSupervisor;
    if (activeSupervisor && !deps.tirionOptions?.tirionExecutor) {
      const swept = await activeSupervisor.sweepStaleSessions();
      if (swept.length > 0) {
        logger.info('Swept stale Tirion subagent sessions', { count: swept.length });
      }
    }

    if (sweepOptions.resume && initialState.crashRecoveryCount > 0) {
      logger.warn(`system | process restarted — resuming from ${initialState.lastCompletedStep}`, {
        crashRecoveryCount: initialState.crashRecoveryCount,
        lastCompletedStep: initialState.lastCompletedStep,
      });
      const pruned = await cleanupOrphanedWorktrees(config.targetRepoPath, deps.gitRunner);
      if (pruned.length > 0) {
        logger.info('Pruned orphaned worktrees after crash recovery', { pruned });
      }
    }

    const effectiveDeps: CrewDependencies =
      activeSupervisor && !deps.tirionOptions?.tirionExecutor
        ? {
            ...deps,
            tirionOptions: {
              ...deps.tirionOptions,
              sessionStorePath,
              supervisor: activeSupervisor,
            },
          }
        : deps;

    const memory = new FileMemoryStore(memoryPath, { encryption: false });
    const journalPath = `${workflowPath}.tool-journal.jsonl`;
    const { app, workflow, getSummary } = buildNightShiftRunner(
      config,
      checkpoint,
      memory,
      logger,
      journalPath,
      effectiveDeps,
    );
    const checkpointer = createWorkflowCheckpointer({ store: new FileWorkflowRunStore(workflowPath) });

    const workflowResult = await app.runWorkflow(workflow, { runId: initialState.runId }, {
      checkpointer,
      threadId: initialState.runId,
      ...(sweepOptions.signal ? { signal: sweepOptions.signal } : {}),
    });

    if (workflowResult.status !== 'succeeded') {
      throw new Error(`Omega workflow ended with status "${workflowResult.status}": ${JSON.stringify(workflowResult.output ?? null)}`);
    }

    return (
      getSummary() ??
      (await generateMorningReport(checkpoint.getState(), config, deps.morningReportOptions))
    );
  } finally {
    ownSupervisor?.dispose();
  }
}

function defaultSleep(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolvePromise) => {
    if (signal?.aborted) {
      resolvePromise();
      return;
    }
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolvePromise();
    }, ms);
    const onAbort = (): void => {
      clearTimeout(timer);
      resolvePromise();
    };
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

/**
 * Runs either a single sweep (`--once`) or the overnight scheduled interval loop.
 */
export async function runOvernightLoop(
  config: TracecutConfig,
  options: { readonly once?: boolean; readonly resume?: boolean; readonly signal?: AbortSignal } = {},
  deps: CrewDependencies = {},
): Promise<MorningReportSummary> {
  const sleep = deps.sleepFn ?? defaultSleep;
  const statePath = deps.stateFilePath ?? join(process.cwd(), 'state', 'run-state.json');
  let shouldResume = Boolean(options.resume) && existsSync(statePath);
  let lastReport = await runNightShiftSweep(config, deps, {
    resume: shouldResume,
    ...(options.signal ? { signal: options.signal } : {}),
  });

  if (options.once) {
    return lastReport;
  }

  const intervalMs = config.runIntervalMinutes * 60_000;
  while (!options.signal?.aborted) {
    await sleep(intervalMs, options.signal);
    if (options.signal?.aborted) {
      break;
    }
    shouldResume = false;
    lastReport = await runNightShiftSweep(config, deps, {
      resume: shouldResume,
      ...(options.signal ? { signal: options.signal } : {}),
    });
  }
  return lastReport;
}
