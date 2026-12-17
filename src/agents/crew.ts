import { existsSync } from 'node:fs';
import { join, resolve } from 'node:path';
import {
  agent,
  createOmega,
  createWorkflowCheckpointer,
  defineWorkflow,
  FileOmegaDurableTaskJournalStore,
  FileWorkflowRunStore,
  inputStep,
  outputStep,
  tool,
  toolStep,
  type OmegaAgent,
} from '@future-agi/omega-core';
import { FileMemoryStore } from '@future-agi/omega-memory';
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
  CheckpointState,
  MorningReportSummary,
  SecurityAlert,
} from '../types.js';
import {
  buildWorktreePaths,
  cleanupOrphanedWorktrees,
  runTirionPatch,
  type GitRunner,
  type TirionRunnerOptions,
} from '../workers/tirionRunner.js';

export interface PatchedCandidate {
  readonly alertId: string;
  readonly worktreePath: string;
  readonly branchName: string;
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

  for (const rec of records) {
    if (!rec.reachability) continue;
    if (rec.status === 'reachable') {
      checkpoint.transitionAlert(rec.alert.id, 'patching');
    }
    const outcome = await runTirionPatch(
      config,
      rec.alert,
      rec.reachability,
      checkpoint,
      logger.child('patcher'),
      deps.tirionOptions,
    );
    if (outcome.succeeded) {
      candidates.push({
        alertId: rec.alert.id,
        worktreePath: outcome.worktreePath,
        branchName: outcome.branchName,
      });
    } else {
      checkpoint.transitionAlert(rec.alert.id, 'refused', {
        refusalReason: outcome.failureReason ?? 'Tirion failed to produce a patch',
      });
    }
  }

  checkpoint.markStepCompleted('patch_alerts');
  await recordAgentMemory(
    memory,
    'patcher-agent',
    config.targetRepoGithub,
    `Patched ${candidates.length} reachable alert(s) out of ${records.length} queued`,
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

  const checkpoint = new CheckpointStore(statePath);
  const initialState = checkpoint.loadOrCreate({
    targetRepoPath: config.targetRepoPath,
    targetRepoGithub: config.targetRepoGithub,
    resume: Boolean(sweepOptions.resume),
  });

  const logger = (deps.logger ?? createLogger({ runId: initialState.runId })).child('crew');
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

  const memory = new FileMemoryStore(memoryPath, { encryption: false });
  const journalPath = `${workflowPath}.tool-journal.jsonl`;
  const { app, workflow, getSummary } = buildNightShiftRunner(config, checkpoint, memory, logger, journalPath, deps);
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
