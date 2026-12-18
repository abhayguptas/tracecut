import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import type { AlertSeverity, SecurityAlert } from '../types.js';

const execFileAsync = promisify(execFile);
const MAX_AUDIT_BUFFER_BYTES = 20 * 1024 * 1024;

export interface CommandResult {
  readonly stdout: string;
  readonly stderr: string;
  readonly exitCode: number;
}

export type AuditCommandRunner = (repoPath: string) => Promise<CommandResult>;

export interface NpmAuditOptions {
  readonly runCommand?: AuditCommandRunner;
  readonly now?: () => string;
}

export class NpmAuditError extends Error {
  readonly code: string | undefined;

  constructor(message: string, code?: string) {
    super(message);
    this.name = 'NpmAuditError';
    this.code = code;
  }
}

interface NpmViaAdvisory {
  readonly source?: number | string;
  readonly name?: string;
  readonly title?: string;
  readonly url?: string;
  readonly severity?: string;
  readonly cwe?: readonly string[];
  readonly range?: string;
}

interface NpmFixTarget {
  readonly name?: string;
  readonly version?: string;
}

interface NpmVulnerabilityV2 {
  readonly name?: string;
  readonly severity?: string;
  readonly isDirect?: boolean;
  readonly via?: readonly (string | NpmViaAdvisory)[];
  readonly effects?: readonly string[];
  readonly range?: string;
  readonly fixAvailable?: boolean | NpmFixTarget;
}

interface NpmAuditReportV2 {
  readonly error?: { readonly code?: string; readonly summary?: string };
  readonly vulnerabilities?: Readonly<Record<string, NpmVulnerabilityV2>>;
}

function defaultCommandRunner(repoPath: string): Promise<CommandResult> {
  return execFileAsync('npm', ['audit', '--json'], {
    cwd: repoPath,
    maxBuffer: MAX_AUDIT_BUFFER_BYTES,
  }).then(
    ({ stdout, stderr }) => ({ stdout, stderr, exitCode: 0 }),
    (err: unknown) => extractCommandErrorOutput(err),
  );
}

function extractCommandErrorOutput(err: unknown): CommandResult {
  const execErr = err as {
    stdout?: string;
    stderr?: string;
    code?: number | string;
    message?: string;
  };
  if (typeof execErr.stdout === 'string' && execErr.stdout.trim().length > 0) {
    return {
      stdout: execErr.stdout,
      stderr: execErr.stderr ?? '',
      exitCode: typeof execErr.code === 'number' ? execErr.code : 1,
    };
  }
  const code = typeof execErr.code === 'string' ? execErr.code : undefined;
  throw new NpmAuditError(
    `Failed to execute npm audit --json: ${execErr.message ?? String(err)}`,
    code,
  );
}

function mapSeverity(raw: string | undefined): AlertSeverity {
  switch (raw?.toLowerCase()) {
    case 'critical':
      return 'critical';
    case 'high':
      return 'high';
    case 'moderate':
    case 'medium':
      return 'medium';
    case 'low':
      return 'low';
    default:
      return 'info';
  }
}

function resolveFixedVersion(
  packageName: string,
  fixAvailable: boolean | NpmFixTarget | undefined,
): string | undefined {
  if (fixAvailable === true) {
    return 'available';
  }
  if (typeof fixAvailable === 'object' && fixAvailable !== null && fixAvailable.version) {
    if (fixAvailable.name && fixAvailable.name !== packageName) {
      return `${fixAvailable.name}@${fixAvailable.version}`;
    }
    return fixAvailable.version;
  }
  return undefined;
}

function buildDirectDependentsMap(
  vulnerabilities: Readonly<Record<string, NpmVulnerabilityV2>>,
): Map<string, Set<string>> {
  const dependents = new Map<string, Set<string>>();
  for (const [pkgName, entry] of Object.entries(vulnerabilities)) {
    if (!entry.isDirect || !Array.isArray(entry.via)) {
      continue;
    }
    for (const viaItem of entry.via) {
      if (typeof viaItem !== 'string') {
        continue;
      }
      const existing = dependents.get(viaItem) ?? new Set<string>();
      existing.add(pkgName);
      dependents.set(viaItem, existing);
    }
  }
  return dependents;
}

function collectAlertsFromEntry(
  pkgName: string,
  entry: NpmVulnerabilityV2,
  directDependents: Map<string, Set<string>>,
  discoveredAt: string,
): SecurityAlert[] {
  if (!Array.isArray(entry.via)) {
    return [];
  }
  const alerts: SecurityAlert[] = [];
  const fixedVersion = resolveFixedVersion(pkgName, entry.fixAvailable);
  const directSet = directDependents.get(pkgName);

  for (const viaItem of entry.via) {
    if (typeof viaItem === 'string' || viaItem.source === undefined) {
      continue;
    }
    const targetPkg = viaItem.name ?? pkgName;
    const advisoryId = String(viaItem.source);
    const dependentsList = directSet
      ? [...directSet].sort((a, b) => a.localeCompare(b))
      : undefined;

    alerts.push({
      id: `npm:${targetPkg}:${advisoryId}`,
      source: 'npm_audit',
      severity: mapSeverity(viaItem.severity ?? entry.severity),
      title: viaItem.title ?? `Vulnerability ${advisoryId} in ${targetPkg}`,
      description: `npm advisory ${advisoryId} affecting ${targetPkg} (${viaItem.range ?? entry.range ?? 'unknown range'})`,
      packageName: targetPkg,
      ...(entry.range !== undefined ? { installedVersion: entry.range } : {}),
      ...(fixedVersion !== undefined ? { fixedVersion } : {}),
      ...(entry.isDirect !== undefined ? { isDirectDependency: entry.isDirect } : {}),
      ...(dependentsList !== undefined && dependentsList.length > 0
        ? { directDependents: dependentsList }
        : {}),
      cweIds: Array.isArray(viaItem.cwe) ? [...viaItem.cwe] : [],
      ...(viaItem.url !== undefined ? { advisoryUrl: viaItem.url } : {}),
      discoveredAt,
    });
  }
  return alerts;
}

/**
 * Parses raw `npm audit --json` output into deduplicated, sorted `SecurityAlert` entries.
 */
export function parseNpmAuditReport(rawJson: string, discoveredAt: string): SecurityAlert[] {
  let report: NpmAuditReportV2;
  try {
    report = JSON.parse(rawJson) as NpmAuditReportV2;
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    throw new NpmAuditError(`Invalid JSON returned by npm audit: ${message}`);
  }

  if (report.error) {
    throw new NpmAuditError(
      report.error.summary ?? 'npm audit reported an execution error',
      report.error.code,
    );
  }

  const vulnerabilities = report.vulnerabilities ?? {};
  const directDependents = buildDirectDependentsMap(vulnerabilities);
  const byId = new Map<string, SecurityAlert>();

  for (const [pkgName, entry] of Object.entries(vulnerabilities)) {
    for (const alert of collectAlertsFromEntry(pkgName, entry, directDependents, discoveredAt)) {
      if (!byId.has(alert.id)) {
        byId.set(alert.id, alert);
      }
    }
  }

  return [...byId.values()].sort((a, b) => a.id.localeCompare(b.id));
}

/**
 * Runs `npm audit --json` in `repoPath` and normalizes all advisories into `SecurityAlert[]`.
 */
export async function runNpmAudit(
  repoPath: string,
  options: NpmAuditOptions = {},
): Promise<SecurityAlert[]> {
  const runner = options.runCommand ?? defaultCommandRunner;
  const result = await runner(repoPath);
  const discoveredAt = options.now?.() ?? new Date().toISOString();

  if (result.stdout.trim().length === 0) {
    throw new NpmAuditError(
      `npm audit produced empty output (exit ${result.exitCode}): ${result.stderr}`,
    );
  }
  return parseNpmAuditReport(result.stdout, discoveredAt);
}
