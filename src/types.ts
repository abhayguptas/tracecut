/**
 * Shared strict domain types for Tracecut's overnight security triage pipeline.
 */

export type AlertSource = 'npm_audit' | 'sonarqube';

export type AlertSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type AlertStatus =
  | 'discovered'
  | 'unreachable'
  | 'reachable'
  | 'patching'
  | 'verified'
  | 'refused'
  | 'pr_opened';

export type PipelineStep =
  | 'initialized'
  | 'scout_npm_audit'
  | 'scout_sonarqube'
  | 'trace_reachability'
  | 'patch_alerts'
  | 'verify_gate'
  | 'open_prs'
  | 'generate_report'
  | 'completed';

export interface SecurityAlert {
  readonly id: string;
  readonly source: AlertSource;
  readonly severity: AlertSeverity;
  readonly title: string;
  readonly description: string;
  readonly packageName?: string;
  readonly installedVersion?: string;
  readonly fixedVersion?: string;
  readonly isDirectDependency?: boolean;
  readonly directDependents?: readonly string[];
  readonly cweIds: readonly string[];
  readonly advisoryUrl?: string;
  readonly filePath?: string;
  readonly line?: number;
  readonly ruleKey?: string;
  readonly discoveredAt: string;
}

export interface CallGraphNode {
  readonly filePath: string;
  readonly symbolName: string;
  readonly line: number;
}

export interface ReachabilityResult {
  readonly alertId: string;
  readonly reachable: boolean;
  readonly confidence: 'deterministic' | 'heuristic' | 'unknown';
  readonly reason: string;
  readonly entrypoints: readonly CallGraphNode[];
  readonly callChain: readonly CallGraphNode[];
  readonly proofPath: readonly string[];
  readonly analyzedFilesCount: number;
  readonly analyzedAt: string;
}

export type PatchOutcome = 'patched' | 'tests_failed' | 'gate_failed' | 'error' | 'skipped';

export interface PatchAttempt {
  readonly alertId: string;
  readonly attemptNumber: number;
  readonly worktreePath: string;
  readonly branchName: string;
  readonly startedAt: string;
  readonly finishedAt: string;
  readonly outcome: PatchOutcome;
  readonly commitSha?: string;
  readonly prUrl?: string;
  readonly regressionTestAdded: boolean;
  readonly testsPassed: boolean;
  readonly sonarGatePassed: boolean;
  readonly summary: string;
  readonly errorMessage?: string;
}

export interface AlertCheckpointRecord {
  readonly alert: SecurityAlert;
  readonly status: AlertStatus;
  readonly reachability?: ReachabilityResult;
  readonly patchAttempts: readonly PatchAttempt[];
  readonly prUrl?: string;
  readonly refusalReason?: string;
  readonly updatedAt: string;
}

export interface CheckpointState {
  readonly schemaVersion: 1;
  readonly runId: string;
  readonly targetRepoPath: string;
  readonly targetRepoGithub: string;
  readonly startedAt: string;
  readonly updatedAt: string;
  readonly lastCompletedStep: PipelineStep;
  readonly crashRecoveryCount: number;
  readonly alerts: Readonly<Record<string, AlertCheckpointRecord>>;
}

export interface MorningReportTotals {
  readonly discovered: number;
  readonly unreachable: number;
  readonly reachable: number;
  readonly patching: number;
  readonly verified: number;
  readonly refused: number;
  readonly prOpened: number;
  readonly noiseReductionPercent: number;
}

export interface MorningReportAlertItem {
  readonly alertId: string;
  readonly source: AlertSource;
  readonly severity: AlertSeverity;
  readonly title: string;
  readonly status: AlertStatus;
  readonly reason: string;
  readonly callChainSummary?: string;
  readonly prUrl?: string;
  readonly attempts: number;
}

export interface MorningReportSummary {
  readonly runId: string;
  readonly generatedAt: string;
  readonly startedAt: string;
  readonly targetRepoPath: string;
  readonly targetRepoGithub: string;
  readonly crashRecoveryCount: number;
  readonly lastCompletedStep: PipelineStep;
  readonly totals: MorningReportTotals;
  readonly items: readonly MorningReportAlertItem[];
  readonly htmlReportPath: string;
  readonly markdownReportPath: string;
}
