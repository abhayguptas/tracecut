import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { TracecutConfig } from '../config.js';
import type { LogContext, StructuredLogEntry } from '../logger.js';
import type { FetchLike } from '../scout/sonarClient.js';
import type {
  AlertCheckpointRecord,
  CheckpointState,
  MorningReportAlertItem,
  MorningReportSummary,
  MorningReportTotals,
  SecurityAlert,
} from '../types.js';
import { buildWorktreePaths } from '../workers/tirionRunner.js';

export interface MorningReportOptions {
  readonly htmlOutputPath?: string;
  readonly markdownOutputPath?: string;
  readonly jsonlLogPath?: string;
  readonly webhookUrl?: string;
  readonly fetchFn?: FetchLike;
  readonly now?: () => string;
}

export interface TimelineEvent {
  readonly timestamp: string;
  readonly level: string;
  readonly component: string;
  readonly message: string;
  readonly isCrashRecovery: boolean;
  readonly context?: LogContext;
}

interface TraceGroupMilestone {
  readonly kind: 'trace_group';
  readonly timestamp: string;
  readonly reachableCount: number;
  readonly silencedCount: number;
  readonly events: readonly TimelineEvent[];
}

interface SingleEventMilestone {
  readonly kind: 'event';
  readonly event: TimelineEvent;
}

type TimelineMilestone = TraceGroupMilestone | SingleEventMilestone;

const KNOWN_LIMITATIONS: readonly string[] = [
  'Dynamic `require(variable)`, `eval()`, and reflection-based imports cannot be resolved statically by the TypeScript Compiler API.',
  'Reachability analysis currently targets TypeScript/JavaScript source graphs; polyglot monorepos (Python/Go/Rust services) are outside tracer scope.',
  'SonarQube Cloud server-side Quality Gate checks inspect the project branch state unless CI analysis runs on newly pushed fix branches.',
  'Transitive npm advisories inside dynamically loaded plugins may appear unreachable if never statically imported from detected entry points.',
];

const FALLBACK_LOGO_SVG = [
  '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128" width="128" height="128" role="img" aria-label="Tracecut">',
  '  <rect x="2" y="2" width="124" height="124" rx="28" fill="#11151E" stroke="#1F2633" stroke-width="2" />',
  '  <path d="M28 40 H54 L52 46 H28 Z" fill="#475569" />',
  '  <path d="M28 84 H44 L42 90 H28 Z" fill="#475569" />',
  '  <line x1="60" y1="30" x2="46" y2="96" stroke="#22D3EE" stroke-width="3" stroke-linecap="round" />',
  '  <path d="M28 63 H60" fill="none" stroke="#E6EDF3" stroke-width="8" stroke-linecap="round" />',
  '  <path d="M60 63 L73 77 L99 42" fill="none" stroke="#10B981" stroke-width="8" stroke-linecap="round" stroke-linejoin="round" />',
  '</svg>',
].join('\n');

function escapeHtml(text: string): string {
  return text
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function safeHref(url: string | undefined): string | undefined {
  if (!url) return undefined;
  return /^https?:\/\//i.test(url) ? url : undefined;
}

function readBrandLogoSvg(): string {
  const moduleDir = dirname(fileURLToPath(import.meta.url));
  const candidates = [
    resolve(moduleDir, '..', '..', 'assets', 'logo.svg'),
    resolve(process.cwd(), 'assets', 'logo.svg'),
  ];
  for (const path of candidates) {
    if (!existsSync(path)) continue;
    try {
      const content = readFileSync(path, 'utf8').trim();
      if (content.startsWith('<svg')) {
        return content;
      }
    } catch {
      // Fall back to inline SVG if reading fails
    }
  }
  return FALLBACK_LOGO_SVG;
}

function buildFaviconDataUri(svg: string): string {
  return `data:image/svg+xml;charset=utf-8,${encodeURIComponent(svg)}`;
}

function formatUtcTime(timestamp: string): string {
  const parsed = new Date(timestamp);
  if (Number.isNaN(parsed.getTime())) {
    return timestamp || '--:--:-- UTC';
  }
  const hh = String(parsed.getUTCHours()).padStart(2, '0');
  const mm = String(parsed.getUTCMinutes()).padStart(2, '0');
  const ss = String(parsed.getUTCSeconds()).padStart(2, '0');
  return `${hh}:${mm}:${ss} UTC`;
}

function shortenRunId(runId: string): string {
  return runId.length > 12 ? runId.slice(0, 8) : runId;
}

function computeReportTotals(state: CheckpointState): MorningReportTotals {
  const counts = {
    discovered: 0,
    unreachable: 0,
    reachable: 0,
    patching: 0,
    verified: 0,
    refused: 0,
    prOpened: 0,
  };
  const records = Object.values(state.alerts);
  for (const record of records) {
    if (record.status === 'pr_opened') counts.prOpened += 1;
    else if (record.status === 'verified') counts.verified += 1;
    else if (record.status === 'refused') counts.refused += 1;
    else if (record.status === 'patching') counts.patching += 1;
    else if (record.status === 'reachable') counts.reachable += 1;
    else if (record.status === 'unreachable') counts.unreachable += 1;
    else counts.discovered += 1;
  }
  const total = records.length;
  const noiseReductionPercent = total > 0 ? Math.round((counts.unreachable / total) * 100) : 0;
  return { ...counts, discovered: total, noiseReductionPercent };
}

function countProvenReachable(records: readonly AlertCheckpointRecord[]): number {
  return records.filter(
    (rec) =>
      rec.reachability?.reachable === true ||
      rec.status === 'reachable' ||
      rec.status === 'patching' ||
      rec.status === 'verified' ||
      rec.status === 'pr_opened' ||
      rec.status === 'refused',
  ).length;
}

function toAlertItems(records: readonly AlertCheckpointRecord[]): MorningReportAlertItem[] {
  return records.map((rec) => {
    const callChainSummary = rec.reachability?.proofPath.join(' -> ');
    const reason = rec.refusalReason ?? rec.reachability?.reason ?? rec.alert.description;
    return {
      alertId: rec.alert.id,
      source: rec.alert.source,
      severity: rec.alert.severity,
      title: rec.alert.title,
      status: rec.status,
      reason,
      ...(callChainSummary ? { callChainSummary } : {}),
      ...(rec.prUrl !== undefined ? { prUrl: rec.prUrl } : {}),
      attempts: rec.patchAttempts.length,
    };
  });
}

function readTimelineEvents(jsonlPath: string, runId: string): TimelineEvent[] {
  if (!existsSync(jsonlPath)) {
    return [];
  }
  const raw = readFileSync(jsonlPath, 'utf8');
  const events: TimelineEvent[] = [];
  for (const line of raw.split('\n')) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    try {
      const entry = JSON.parse(trimmed) as Partial<StructuredLogEntry>;
      if (entry.runId && entry.runId !== runId) continue;
      const message = String(entry.message ?? '');
      const isCrashRecovery = /process restarted|resuming from|crash/i.test(message);
      events.push({
        timestamp: String(entry.timestamp ?? ''),
        level: String(entry.level ?? 'info'),
        component: String(entry.component ?? 'tracecut'),
        message,
        isCrashRecovery,
        ...(entry.context !== undefined ? { context: entry.context } : {}),
      });
    } catch {
      // Skip malformed partial log lines caused by abrupt power loss
    }
  }
  return events;
}

function buildHeadline(
  totals: MorningReportTotals,
  provenReachable: number,
): string {
  const patchedVerified = totals.verified + totals.prOpened;
  return `${totals.discovered} alerts scanned -> ${provenReachable} proven reachable -> ${patchedVerified} patched & SonarQube-verified -> ${totals.refused} refused for human review`;
}

function buildTimelineMilestones(events: readonly TimelineEvent[]): TimelineMilestone[] {
  const milestones: TimelineMilestone[] = [];
  let traceBuffer: TimelineEvent[] = [];

  const flushTraces = (): void => {
    if (traceBuffer.length === 0) return;
    let reachableCount = 0;
    let silencedCount = 0;
    for (const item of traceBuffer) {
      if (item.context?.reachable === true) reachableCount += 1;
      else silencedCount += 1;
    }
    milestones.push({
      kind: 'trace_group',
      timestamp: traceBuffer[traceBuffer.length - 1]?.timestamp ?? '',
      reachableCount,
      silencedCount,
      events: traceBuffer,
    });
    traceBuffer = [];
  };

  for (const ev of events) {
    if (ev.message === 'Traced alert reachability') {
      traceBuffer.push(ev);
    } else {
      flushTraces();
      milestones.push({ kind: 'event', event: ev });
    }
  }
  flushTraces();
  return milestones;
}

function renderMarkdownTimeline(events: readonly TimelineEvent[]): string {
  if (events.length === 0) {
    return '_No timeline events recorded in `runs/night-shift.jsonl`._';
  }
  return events
    .map((ev) => {
      const badge = ev.isCrashRecovery ? ' **[CRASH + RESUME]**' : '';
      return `- \`${ev.timestamp}\` \`[${ev.level.toUpperCase()}]\` (${ev.component})${badge}: ${ev.message}`;
    })
    .join('\n');
}

function renderMarkdownVerifiedSection(items: readonly MorningReportAlertItem[]): string {
  const verified = items.filter((i) => i.status === 'pr_opened' || i.status === 'verified');
  if (verified.length === 0) {
    return '_No verified patches or PRs were produced during this shift._';
  }
  const header = '| Alert ID | Severity | Status | PR / Branch | Proof Path |\n| --- | --- | --- | --- | --- |';
  const rows = verified.map((item) => {
    const prCell = item.prUrl ? `[PR](${item.prUrl})` : `\`${item.status}\``;
    const proof = item.callChainSummary ?? item.reason;
    return `| \`${item.alertId}\` | ${item.severity} | ${item.status} | ${prCell} | \`${proof}\` |`;
  });
  return [header, ...rows].join('\n');
}

function renderMarkdownConfessions(items: readonly MorningReportAlertItem[]): string {
  const refused = items.filter((i) => i.status === 'refused');
  const unreachable = items.filter((i) => i.status === 'unreachable');
  const refusedText = refused.length === 0
    ? '- None — no reachable patches failed verification.'
    : refused.map((r) => `- **\`${r.alertId}\`** (${r.severity}, ${r.attempts} attempt(s)): ${r.reason}`).join('\n');
  const unreachableText = unreachable.length === 0
    ? '- None.'
    : unreachable.map((u) => `- **\`${u.alertId}\`** (${u.severity}): ${u.reason}`).join('\n');

  return [
    '### Refused for Human Review',
    refusedText,
    '',
    '### Unreachable Noise Safely Silenced',
    unreachableText,
  ].join('\n');
}

function renderMarkdownReport(
  summary: MorningReportSummary,
  provenReachable: number,
  timeline: readonly TimelineEvent[],
): string {
  const headline = buildHeadline(summary.totals, provenReachable);
  const limitations = KNOWN_LIMITATIONS.map((item) => `- ${item}`).join('\n');

  return [
    '# Tracecut Morning Report',
    '',
    `> **${headline}**`,
    '',
    `- **Repository**: \`${summary.targetRepoGithub}\` (\`${summary.targetRepoPath}\`)`,
    `- **Run ID**: \`${summary.runId}\``,
    `- **Shift Window**: \`${summary.startedAt}\` -> \`${summary.generatedAt}\``,
    `- **Crash Recoveries**: ${summary.crashRecoveryCount} (last step: \`${summary.lastCompletedStep}\`)`,
    `- **Noise Reduction**: ${summary.totals.noiseReductionPercent}%`,
    '',
    '## Shift Timeline',
    renderMarkdownTimeline(timeline),
    '',
    '## Verified Fixes & Pull Requests',
    renderMarkdownVerifiedSection(summary.items),
    '',
    '## Honest Confessions / Needs Your Coffee',
    renderMarkdownConfessions(summary.items),
    '',
    '## What Tracecut Still Gets Wrong',
    limitations,
    '',
  ].join('\n');
}

function formatSourceLabel(source: SecurityAlert['source']): string {
  return source === 'sonarqube' ? 'SonarQube' : 'npm audit';
}

function getTargetLabel(alert: SecurityAlert): string {
  if (alert.source === 'npm_audit') {
    const pkg = alert.packageName ?? 'unknown-package';
    return alert.installedVersion ? `${pkg}@${alert.installedVersion}` : pkg;
  }
  const file = alert.filePath ?? 'unknown-file';
  return alert.line !== undefined ? `${file}:${alert.line}` : file;
}

function getLatestPatchDetails(
  record: AlertCheckpointRecord,
  targetRepoPath: string,
): { branchName: string; summary: string; testsPassed: boolean } {
  const attempts = record.patchAttempts;
  const patched = [...attempts].reverse().find((a) => a.outcome === 'patched');
  const latest = patched ?? attempts[attempts.length - 1];
  const fallbackBranch = buildWorktreePaths(targetRepoPath, record.alert.id).branchName;
  return {
    branchName: latest?.branchName ?? fallbackBranch,
    summary: latest?.summary ?? record.reachability?.reason ?? 'Security fix verified by deterministic gate.',
    testsPassed: latest?.testsPassed ?? true,
  };
}

function recommendNextStep(record: AlertCheckpointRecord): string {
  const reason = (record.refusalReason ?? '').toLowerCase();
  if (reason.includes('npm test failed') || reason.includes('failing test')) {
    return 'Inspect the failing test output and verify whether the patch introduced a regression or needs an updated test assertion.';
  }
  if (reason.includes('quality gate') || reason.includes('sonar')) {
    return 'Review the SonarQube Quality Gate conditions and verify the flagged file was patched for the reported rule.';
  }
  if (reason.includes('still reported') || reason.includes('remains reachable')) {
    return 'Check whether fixing this advisory requires a major-version upgrade or refactoring call sites away from the vulnerable API.';
  }
  if (reason.includes('permission') || reason.includes('quota') || reason.includes('rate limit')) {
    return 'Re-run this alert once API quota or local permissions are restored, or apply the fix manually along the proof path.';
  }
  return 'Review the reachability proof path and apply a targeted fix in a clean branch, then run the full test suite.';
}

function getSeverityBadgeClass(severity: SecurityAlert['severity']): string {
  if (severity === 'critical') return 'pill-danger';
  if (severity === 'high') return 'pill-amber';
  if (severity === 'medium') return 'pill-cyan';
  return 'pill-slate';
}

function getAgentPillClass(component: string): string {
  const key = component.toLowerCase();
  if (key.includes('scout')) return 'agent-scout';
  if (key.includes('tracer')) return 'agent-tracer';
  if (key.includes('patcher')) return 'agent-patcher';
  if (key.includes('gatekeeper') || key.includes('verifier')) return 'agent-gatekeeper';
  if (key.includes('cli')) return 'agent-cli';
  return 'agent-crew';
}

function renderContextPills(context?: LogContext): string {
  if (!context) return '';
  const entries = Object.entries(context).slice(0, 4);
  if (entries.length === 0) return '';
  return entries
    .map(([key, value]) => {
      const rawVal = typeof value === 'string' ? value : JSON.stringify(value);
      const compact = rawVal.length > 44 ? `${rawVal.slice(0, 41)}...` : rawVal;
      return `<span class="meta-chip"><strong>${escapeHtml(key)}:</strong> ${escapeHtml(compact)}</span>`;
    })
    .join('');
}

function renderNavbar(summary: MorningReportSummary, logoSvg: string): string {
  const shortId = shortenRunId(summary.runId);
  return `<header class="navbar">
  <div class="brand">
    <div class="brand-mark">${logoSvg}</div>
    <div class="brand-copy">
      <div class="brand-title">TRACECUT</div>
      <div class="brand-sub">Night Shift Security Autopsy</div>
    </div>
  </div>
  <div class="header-strip">
    <span class="nav-pill" title="${escapeHtml(summary.targetRepoPath)}"><span class="pill-label">Repo</span> <code>${escapeHtml(summary.targetRepoGithub)}</code></span>
    <button type="button" class="nav-pill nav-btn" id="copy-run-id" data-copy="${escapeHtml(summary.runId)}" title="Copy full Run ID: ${escapeHtml(summary.runId)}">
      <span class="pill-label">Run</span> <code id="copy-run-label">${escapeHtml(shortId)}</code>
    </button>
    <span class="nav-pill"><span class="pill-label">Noise Cut</span> <strong class="tabular">${summary.totals.noiseReductionPercent}%</strong></span>
    <span class="nav-pill"><span class="pill-label">Recoveries</span> <strong class="tabular">${summary.crashRecoveryCount}</strong></span>
    <button type="button" class="action-btn" id="theme-toggle" aria-label="Toggle theme">Light Theme</button>
    <button type="button" class="action-btn action-primary" id="print-report">Print / Save PDF</button>
  </div>
</header>`;
}

function renderFunnelBar(summary: MorningReportSummary, provenReachable: number): string {
  const total = summary.totals.discovered;
  const verified = summary.totals.verified + summary.totals.prOpened;
  const silenced = summary.totals.unreachable;
  const refused = summary.totals.refused;
  const pct = (value: number): number => (total > 0 ? Math.round((value / total) * 100) : 0);

  return `<div class="funnel-box">
  <div class="funnel-header">
    <span>Signal-to-Noise Reduction Funnel</span>
    <span class="tabular muted">${total} scanned &rarr; ${provenReachable} reachable (${pct(provenReachable)}%) &rarr; ${verified} verified / ${refused} refused</span>
  </div>
  <div class="funnel-track" role="img" aria-label="Signal to noise funnel">
    <div class="funnel-seg seg-verified" style="width:${pct(verified)}%" title="Verified: ${verified}"></div>
    <div class="funnel-seg seg-refused" style="width:${pct(refused)}%" title="Refused: ${refused}"></div>
    <div class="funnel-seg seg-queued" style="width:${Math.max(0, pct(provenReachable - verified - refused))}%" title="Other Reachable: ${Math.max(0, provenReachable - verified - refused)}"></div>
    <div class="funnel-seg seg-silenced" style="width:${pct(silenced)}%" title="Silenced Noise: ${silenced}"></div>
  </div>
  <div class="funnel-legend">
    <span><i class="dot dot-emerald"></i> Verified (${verified})</span>
    <span><i class="dot dot-amber"></i> Refused (${refused})</span>
    <span><i class="dot dot-cyan"></i> Reachable Queued (${Math.max(0, provenReachable - verified - refused)})</span>
    <span><i class="dot dot-slate"></i> Silenced Noise (${silenced})</span>
  </div>
</div>`;
}

function renderHeroAndKpis(summary: MorningReportSummary, provenReachable: number): string {
  const headline = buildHeadline(summary.totals, provenReachable);
  const patchedVerified = summary.totals.verified + summary.totals.prOpened;

  return `<section class="panel hero-panel">
  <div class="hero-top">
    <div>
      <div class="eyebrow">Shift Summary &middot; ${escapeHtml(formatUtcTime(summary.startedAt))} &ndash; ${escapeHtml(formatUtcTime(summary.generatedAt))}</div>
      <p class="hero-headline">${escapeHtml(headline)}</p>
    </div>
    <span class="pill pill-emerald">Step: ${escapeHtml(summary.lastCompletedStep)}</span>
  </div>
  <div class="kpi-grid">
    <div class="kpi-card">
      <span class="kpi-label">Alerts Scanned</span>
      <strong class="kpi-value tabular">${summary.totals.discovered}</strong>
    </div>
    <div class="kpi-card kpi-slate">
      <span class="kpi-label">Silenced Noise</span>
      <strong class="kpi-value tabular">${summary.totals.unreachable}</strong>
    </div>
    <div class="kpi-card kpi-cyan">
      <span class="kpi-label">Proven Reachable</span>
      <strong class="kpi-value tabular">${provenReachable}</strong>
    </div>
    <div class="kpi-card kpi-emerald">
      <span class="kpi-label">Patched &amp; Verified</span>
      <strong class="kpi-value tabular">${patchedVerified}</strong>
    </div>
    <div class="kpi-card kpi-amber">
      <span class="kpi-label">Refused for Human Review</span>
      <strong class="kpi-value tabular">${summary.totals.refused}</strong>
    </div>
  </div>
  ${renderFunnelBar(summary, provenReachable)}
</section>`;
}

function renderVerifiedCard(record: AlertCheckpointRecord, targetRepoPath: string): string {
  const details = getLatestPatchDetails(record, targetRepoPath);
  const href = safeHref(record.prUrl);
  const prMarkup = href
    ? `<a class="pr-link" href="${escapeHtml(href)}" target="_blank" rel="noopener noreferrer">${escapeHtml(href)}</a>`
    : `<code>${escapeHtml(details.branchName)}</code>`;
  const proof = record.reachability?.proofPath.join(' -> ') ?? 'Direct call path';
  const testBadge = details.testsPassed
    ? '<span class="pill pill-emerald">Tests Passed</span>'
    : '<span class="pill pill-slate">Tests Checked</span>';

  return `<article class="finding-card finding-verified">
  <div class="finding-head">
    <div class="finding-id-row">
      <code class="alert-id">${escapeHtml(record.alert.id)}</code>
      <span class="pill pill-slate">${escapeHtml(formatSourceLabel(record.alert.source))}</span>
      <span class="pill ${getSeverityBadgeClass(record.alert.severity)}">${escapeHtml(record.alert.severity)}</span>
    </div>
    <div class="gate-badges">
      ${testBadge}
      <span class="pill pill-emerald">Reachability Cleared</span>
    </div>
  </div>
  <h3 class="finding-title">${escapeHtml(record.alert.title)}</h3>
  <div class="finding-meta">
    <span><strong>Target:</strong> <code>${escapeHtml(getTargetLabel(record.alert))}</code></span>
    <span><strong>Branch / PR:</strong> ${prMarkup}</span>
  </div>
  <p class="finding-summary">${escapeHtml(details.summary)}</p>
  <div class="proof-line"><span>Proof:</span> <code>${escapeHtml(proof)}</code></div>
</article>`;
}

function renderVerifiedSection(records: readonly AlertCheckpointRecord[], targetRepoPath: string): string {
  const verified = records.filter((r) => r.status === 'pr_opened' || r.status === 'verified');
  const body = verified.length === 0
    ? '<p class="empty-note">No verified patches or pull requests were produced during this shift.</p>'
    : `<div class="cards-grid">${verified.map((r) => renderVerifiedCard(r, targetRepoPath)).join('\n')}</div>`;

  return `<section class="panel">
  <div class="section-head">
    <div>
      <h2>Verified Patches</h2>
      <p class="section-sub">Fixes verified against target test suites and reachability/quality gates.</p>
    </div>
    <span class="pill pill-emerald tabular">${verified.length} verified</span>
  </div>
  ${body}
</section>`;
}

function renderRefusedCard(record: AlertCheckpointRecord): string {
  const reason = record.refusalReason ?? record.reachability?.reason ?? 'Failed deterministic verification gate.';
  const nextStep = recommendNextStep(record);
  const attempts = record.patchAttempts.length;

  return `<article class="finding-card finding-refused">
  <div class="finding-head">
    <div class="finding-id-row">
      <code class="alert-id">${escapeHtml(record.alert.id)}</code>
      <span class="pill pill-slate">${escapeHtml(formatSourceLabel(record.alert.source))}</span>
      <span class="pill ${getSeverityBadgeClass(record.alert.severity)}">${escapeHtml(record.alert.severity)}</span>
    </div>
    <span class="pill pill-amber tabular">${attempts} attempt(s)</span>
  </div>
  <h3 class="finding-title">${escapeHtml(record.alert.title)}</h3>
  <div class="finding-meta">
    <span><strong>Target:</strong> <code>${escapeHtml(getTargetLabel(record.alert))}</code></span>
  </div>
  <div class="autopsy-reason">
    <div class="autopsy-label">Deterministic Gate Refusal Reason</div>
    <p>${escapeHtml(reason)}</p>
  </div>
  <div class="next-step-box">
    <div class="next-step-label">Recommended Next Step</div>
    <p>${escapeHtml(nextStep)}</p>
  </div>
</article>`;
}

function renderRefusedSection(records: readonly AlertCheckpointRecord[]): string {
  const refused = records.filter((r) => r.status === 'refused');
  const body = refused.length === 0
    ? '<p class="empty-note">None — no patches were refused by the deterministic gate during this shift.</p>'
    : `<div class="cards-grid">${refused.map(renderRefusedCard).join('\n')}</div>`;

  return `<section class="panel">
  <div class="section-head">
    <div>
      <h2>Refused by Deterministic Gate &mdash; Human Review Required</h2>
      <p class="section-sub">Honest autopsies for reachable alerts that failed tests, quality gates, or automated patching.</p>
    </div>
    <span class="pill pill-amber tabular">${refused.length} refused</span>
  </div>
  ${body}
</section>`;
}

function getVerdictInfo(record: AlertCheckpointRecord): { label: string; badgeClass: string; filterKey: string } {
  if (record.status === 'unreachable') {
    return { label: 'Silenced Noise', badgeClass: 'pill-slate', filterKey: 'silenced' };
  }
  if (record.status === 'pr_opened' || record.status === 'verified') {
    return { label: 'Verified', badgeClass: 'pill-emerald', filterKey: 'reachable' };
  }
  if (record.status === 'refused') {
    return { label: 'Refused', badgeClass: 'pill-amber', filterKey: 'reachable' };
  }
  return { label: 'Reachable', badgeClass: 'pill-cyan', filterKey: 'reachable' };
}

function renderMatrixRow(record: AlertCheckpointRecord): string {
  const verdict = getVerdictInfo(record);
  const target = getTargetLabel(record.alert);
  const proof = record.reachability?.proofPath.join(' -> ') ?? '';
  const reason = record.refusalReason ?? record.reachability?.reason ?? record.alert.description;
  const searchText = `${record.alert.id} ${target} ${record.alert.title} ${reason} ${proof}`.toLowerCase();

  return `<tr class="matrix-row" data-verdict="${verdict.filterKey}" data-source="${escapeHtml(record.alert.source)}" data-search="${escapeHtml(searchText)}">
  <td><code>${escapeHtml(record.alert.id)}</code></td>
  <td><code>${escapeHtml(target)}</code></td>
  <td><span class="pill ${verdict.badgeClass}">${escapeHtml(verdict.label)}</span></td>
  <td>
    <details class="inline-details">
      <summary>${escapeHtml(reason)}</summary>
      ${proof ? `<div class="proof-detail"><code>${escapeHtml(proof)}</code></div>` : ''}
    </details>
  </td>
</tr>`;
}

function renderReachabilityMatrixSection(records: readonly AlertCheckpointRecord[]): string {
  const silencedCount = records.filter((r) => r.status === 'unreachable').length;
  const reachableCount = records.length - silencedCount;

  return `<section class="panel">
  <details class="drawer">
    <summary class="drawer-summary">
      <div>
        <h2>Reachability Matrix &amp; Silenced Noise</h2>
        <span class="section-sub">${reachableCount} reachable &middot; ${silencedCount} unreachable noise silenced</span>
      </div>
      <span class="pill pill-slate tabular">${records.length} alerts</span>
    </summary>
    <div class="drawer-body">
      <div class="toolbar">
        <input type="search" id="matrix-search" class="search-input" placeholder="Filter alerts by ID, package, file, or proof..." aria-label="Filter reachability matrix" />
        <div class="filter-pills" id="matrix-filters">
          <button type="button" class="filter-pill is-active" data-filter="all">All</button>
          <button type="button" class="filter-pill" data-filter="reachable">Reachable</button>
          <button type="button" class="filter-pill" data-filter="silenced">Silenced Noise</button>
          <button type="button" class="filter-pill" data-filter="sonarqube">SonarQube</button>
          <button type="button" class="filter-pill" data-filter="npm_audit">npm audit</button>
        </div>
      </div>
      <div class="table-wrap">
        <table class="matrix-table">
          <thead>
            <tr><th>Alert ID</th><th>Package / File</th><th>Verdict</th><th>Evidence / Call Path</th></tr>
          </thead>
          <tbody id="matrix-tbody">
            ${records.map(renderMatrixRow).join('\n')}
          </tbody>
        </table>
      </div>
    </div>
  </details>
</section>`;
}

function renderTraceGroupMilestone(group: TraceGroupMilestone): string {
  const total = group.events.length;
  const rows = group.events
    .map((ev) => {
      const alertId = typeof ev.context?.alertId === 'string' ? ev.context.alertId : ev.message;
      const verdict = ev.context?.reachable === true
        ? '<span class="pill pill-cyan">reachable</span>'
        : '<span class="pill pill-slate">silenced</span>';
      return `<li class="trace-subrow"><time class="tabular">${escapeHtml(formatUtcTime(ev.timestamp))}</time> <code>${escapeHtml(alertId)}</code> ${verdict}</li>`;
    })
    .join('\n');

  return `<li class="milestone-item milestone-trace">
  <div class="milestone-main">
    <time class="milestone-time tabular">${escapeHtml(formatUtcTime(group.timestamp))}</time>
    <span class="agent-pill agent-tracer">tracer</span>
    <span class="milestone-msg">TracerAgent analyzed <strong class="tabular">${total}</strong> alert(s) &mdash; <strong class="tabular">${group.reachableCount}</strong> reachable, <strong class="tabular">${group.silencedCount}</strong> silenced</span>
  </div>
  <details class="trace-details">
    <summary>Inspect ${total} individual trace verdicts</summary>
    <ul class="trace-sublist">${rows}</ul>
  </details>
</li>`;
}

function renderSingleMilestone(ev: TimelineEvent): string {
  const cls = ev.isCrashRecovery ? 'milestone-item milestone-crash' : 'milestone-item';
  const crashBadge = ev.isCrashRecovery ? '<span class="pill pill-amber">CRASH + RESUME</span>' : '';
  const agentClass = getAgentPillClass(ev.component);
  const contextHtml = renderContextPills(ev.context);

  return `<li class="${cls}">
  <div class="milestone-main">
    <time class="milestone-time tabular">${escapeHtml(formatUtcTime(ev.timestamp))}</time>
    <span class="agent-pill ${agentClass}">${escapeHtml(ev.component)}</span>
    ${crashBadge}
    <span class="milestone-msg">${escapeHtml(ev.message)}</span>
  </div>
  ${contextHtml ? `<div class="milestone-meta">${contextHtml}</div>` : ''}
</li>`;
}

function renderRawAuditDrawer(events: readonly TimelineEvent[]): string {
  const rows = events
    .map((ev) => {
      const levelUpper = ev.level.toUpperCase();
      const contextStr = ev.context ? ` ${JSON.stringify(ev.context)}` : '';
      const searchText = `${ev.level} ${ev.component} ${ev.message}${contextStr}`.toLowerCase();
      return `<div class="raw-log-row" data-level="${escapeHtml(levelUpper)}" data-search="${escapeHtml(searchText)}">
  <span class="raw-ts tabular">${escapeHtml(ev.timestamp)}</span>
  <span class="raw-lvl lvl-${escapeHtml(ev.level.toLowerCase())}">${escapeHtml(levelUpper)}</span>
  <span class="raw-comp">[${escapeHtml(ev.component)}]</span>
  <span class="raw-msg">${escapeHtml(ev.message)}${contextStr ? ` <code>${escapeHtml(contextStr.trim())}</code>` : ''}</span>
</div>`;
    })
    .join('\n');

  return `<details class="drawer raw-drawer">
  <summary class="drawer-summary">
    <span>Inspect Raw Audit Log (<span class="tabular">${events.length}</span> events)</span>
    <span class="pill pill-slate">JSONL Stream</span>
  </summary>
  <div class="drawer-body">
    <div class="toolbar">
      <input type="search" id="raw-log-search" class="search-input" placeholder="Search raw audit log..." aria-label="Search raw audit log" />
      <div class="filter-pills" id="raw-level-filters">
        <button type="button" class="filter-pill is-active" data-level="ALL">ALL</button>
        <button type="button" class="filter-pill" data-level="INFO">INFO</button>
        <button type="button" class="filter-pill" data-level="WARN">WARN</button>
        <button type="button" class="filter-pill" data-level="ERROR">ERROR</button>
      </div>
    </div>
    <div class="raw-log-list" id="raw-log-list">
      ${rows || '<p class="empty-note">No audit events recorded.</p>'}
    </div>
  </div>
</details>`;
}

function renderTimelineSection(events: readonly TimelineEvent[]): string {
  const milestones = buildTimelineMilestones(events);
  const milestoneList = milestones.length === 0
    ? '<p class="empty-note">No timeline events recorded in <code>runs/night-shift.jsonl</code>.</p>'
    : `<ul class="milestone-list">${milestones
        .map((m) => (m.kind === 'trace_group' ? renderTraceGroupMilestone(m) : renderSingleMilestone(m.event)))
        .join('\n')}</ul>`;

  return `<section class="panel">
  <div class="section-head">
    <div>
      <h2>Shift Timeline</h2>
      <p class="section-sub">Key pipeline milestones with consecutive reachability checks collapsed automatically.</p>
    </div>
    <span class="pill pill-slate tabular">${milestones.length} milestones</span>
  </div>
  ${milestoneList}
  ${renderRawAuditDrawer(events)}
</section>`;
}

const DASHBOARD_CSS = `
:root {
  --bg: #090B10;
  --surface: #11151E;
  --surface-2: #161B26;
  --border: #1F2633;
  --fg: #E6EDF3;
  --muted: #94A3B8;
  --subtle: #64748B;
  --emerald: #10B981;
  --emerald-bg: rgba(16, 185, 129, 0.12);
  --emerald-bd: rgba(16, 185, 129, 0.35);
  --amber: #F59E0B;
  --amber-bg: rgba(245, 158, 11, 0.12);
  --amber-bd: rgba(245, 158, 11, 0.38);
  --cyan: #22D3EE;
  --cyan-bg: rgba(34, 211, 238, 0.12);
  --cyan-bd: rgba(34, 211, 238, 0.35);
  --danger: #F87171;
  --danger-bg: rgba(248, 113, 113, 0.12);
  --danger-bd: rgba(248, 113, 113, 0.35);
  --slate-bg: rgba(148, 163, 184, 0.1);
  --slate-bd: rgba(148, 163, 184, 0.24);
}
[data-theme="light"] {
  --bg: #F8FAFC;
  --surface: #FFFFFF;
  --surface-2: #F1F5F9;
  --border: #E2E8F0;
  --fg: #0F172A;
  --muted: #475569;
  --subtle: #64748B;
  --emerald: #059669;
  --emerald-bg: rgba(5, 150, 105, 0.1);
  --emerald-bd: rgba(5, 150, 105, 0.3);
  --amber: #D97706;
  --amber-bg: rgba(217, 119, 6, 0.1);
  --amber-bd: rgba(217, 119, 6, 0.35);
  --cyan: #0891B2;
  --cyan-bg: rgba(8, 145, 178, 0.1);
  --cyan-bd: rgba(8, 145, 178, 0.3);
  --danger: #DC2626;
  --danger-bg: rgba(220, 38, 38, 0.1);
  --danger-bd: rgba(220, 38, 38, 0.3);
  --slate-bg: rgba(100, 116, 139, 0.1);
  --slate-bd: rgba(100, 116, 139, 0.24);
}
* { box-sizing: border-box; }
body {
  margin: 0;
  background: var(--bg);
  color: var(--fg);
  font-family: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", Helvetica, Arial, sans-serif;
  line-height: 1.5;
  -webkit-font-smoothing: antialiased;
}
.tabular { font-variant-numeric: tabular-nums; }
code {
  font-family: ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, monospace;
  font-size: 0.84em;
  background: var(--surface-2);
  border: 1px solid var(--border);
  padding: 0.08rem 0.38rem;
  border-radius: 5px;
}
.navbar {
  position: sticky;
  top: 0;
  z-index: 20;
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 0.85rem;
  padding: 0.85rem 1.5rem;
  background: var(--surface);
  border-bottom: 1px solid var(--border);
}
.brand { display: flex; align-items: center; gap: 0.75rem; }
.brand-mark svg { width: 34px; height: 34px; display: block; border-radius: 8px; }
.brand-title { font-size: 0.92rem; font-weight: 700; letter-spacing: 0.09em; }
.brand-sub { font-size: 0.76rem; color: var(--muted); }
.header-strip { display: flex; flex-wrap: wrap; align-items: center; gap: 0.5rem; }
.nav-pill {
  display: inline-flex;
  align-items: center;
  gap: 0.35rem;
  padding: 0.3rem 0.6rem;
  border-radius: 7px;
  border: 1px solid var(--border);
  background: var(--surface-2);
  font-size: 0.78rem;
  color: var(--fg);
}
.nav-btn { cursor: pointer; font-family: inherit; }
.nav-btn:hover, .action-btn:hover { border-color: var(--cyan); }
.pill-label { color: var(--muted); }
.action-btn {
  cursor: pointer;
  padding: 0.34rem 0.72rem;
  border-radius: 7px;
  border: 1px solid var(--border);
  background: var(--surface-2);
  color: var(--fg);
  font-size: 0.78rem;
  font-weight: 500;
  font-family: inherit;
}
.action-primary { background: var(--emerald-bg); border-color: var(--emerald-bd); color: var(--emerald); font-weight: 600; }
.shell { max-width: 1120px; margin: 1.4rem auto 3rem; padding: 0 1.25rem; display: grid; gap: 1.15rem; }
.panel {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 12px;
  padding: 1.25rem 1.35rem;
}
.hero-top { display: flex; flex-wrap: wrap; align-items: flex-start; justify-content: space-between; gap: 0.75rem; }
.eyebrow { font-size: 0.75rem; text-transform: uppercase; letter-spacing: 0.07em; color: var(--muted); margin-bottom: 0.3rem; }
.hero-headline { margin: 0; font-size: 1.05rem; font-weight: 600; color: var(--fg); }
.kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(165px, 1fr)); gap: 0.75rem; margin-top: 1rem; }
.kpi-card {
  background: var(--surface-2);
  border: 1px solid var(--border);
  border-top: 2px solid var(--border);
  border-radius: 9px;
  padding: 0.75rem 0.9rem;
}
.kpi-slate { border-top-color: var(--subtle); }
.kpi-cyan { border-top-color: var(--cyan); }
.kpi-emerald { border-top-color: var(--emerald); }
.kpi-amber { border-top-color: var(--amber); }
.kpi-label { display: block; font-size: 0.76rem; color: var(--muted); }
.kpi-value { display: block; font-size: 1.55rem; font-weight: 700; margin-top: 0.15rem; }
.funnel-box { margin-top: 1rem; padding-top: 0.9rem; border-top: 1px solid var(--border); }
.funnel-header { display: flex; flex-wrap: wrap; justify-content: space-between; gap: 0.5rem; font-size: 0.8rem; margin-bottom: 0.45rem; }
.funnel-track { display: flex; height: 10px; border-radius: 999px; overflow: hidden; background: var(--surface-2); border: 1px solid var(--border); }
.funnel-seg { height: 100%; }
.seg-verified { background: var(--emerald); }
.seg-refused { background: var(--amber); }
.seg-queued { background: var(--cyan); }
.seg-silenced { background: var(--subtle); opacity: 0.55; }
.funnel-legend { display: flex; flex-wrap: wrap; gap: 1rem; margin-top: 0.5rem; font-size: 0.76rem; color: var(--muted); }
.dot { display: inline-block; width: 8px; height: 8px; border-radius: 50%; margin-right: 0.25rem; }
.dot-emerald { background: var(--emerald); }
.dot-amber { background: var(--amber); }
.dot-cyan { background: var(--cyan); }
.dot-slate { background: var(--subtle); }
.section-head { display: flex; flex-wrap: wrap; align-items: flex-start; justify-content: space-between; gap: 0.6rem; margin-bottom: 0.95rem; }
h2 { margin: 0; font-size: 1.05rem; font-weight: 600; letter-spacing: -0.01em; }
.section-sub { margin: 0.15rem 0 0; font-size: 0.82rem; color: var(--muted); }
.pill {
  display: inline-flex;
  align-items: center;
  padding: 0.14rem 0.52rem;
  border-radius: 999px;
  font-size: 0.73rem;
  font-weight: 600;
  border: 1px solid transparent;
}
.pill-emerald { background: var(--emerald-bg); border-color: var(--emerald-bd); color: var(--emerald); }
.pill-amber { background: var(--amber-bg); border-color: var(--amber-bd); color: var(--amber); }
.pill-cyan { background: var(--cyan-bg); border-color: var(--cyan-bd); color: var(--cyan); }
.pill-danger { background: var(--danger-bg); border-color: var(--danger-bd); color: var(--danger); }
.pill-slate { background: var(--slate-bg); border-color: var(--slate-bd); color: var(--muted); }
.cards-grid { display: grid; gap: 0.85rem; }
.finding-card {
  background: var(--surface-2);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 0.95rem 1.05rem;
}
.finding-verified { border-left: 3px solid var(--emerald); }
.finding-refused { border-left: 3px solid var(--amber); border-color: var(--amber-bd); }
.finding-head { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 0.5rem; }
.finding-id-row, .gate-badges { display: flex; flex-wrap: wrap; align-items: center; gap: 0.4rem; }
.alert-id { font-weight: 600; color: var(--fg); }
.finding-title { margin: 0.55rem 0 0.45rem; font-size: 0.95rem; font-weight: 600; }
.finding-meta { display: flex; flex-wrap: wrap; gap: 1rem; font-size: 0.8rem; color: var(--muted); margin-bottom: 0.5rem; }
.finding-summary { margin: 0.35rem 0; font-size: 0.85rem; color: var(--fg); }
.proof-line { font-size: 0.78rem; color: var(--muted); margin-top: 0.4rem; word-break: break-word; }
.pr-link { color: var(--emerald); text-decoration: underline; text-underline-offset: 2px; }
.autopsy-reason, .next-step-box {
  margin-top: 0.55rem;
  padding: 0.6rem 0.75rem;
  border-radius: 8px;
  border: 1px solid var(--border);
  background: var(--surface);
  font-size: 0.82rem;
}
.autopsy-reason { border-color: var(--amber-bd); }
.autopsy-label { font-size: 0.72rem; font-weight: 700; text-transform: uppercase; letter-spacing: 0.05em; color: var(--amber); margin-bottom: 0.2rem; }
.next-step-label { font-size: 0.72rem; font-weight: 700; text-transform: uppercase; letter-spacing: 0.05em; color: var(--cyan); margin-bottom: 0.2rem; }
.autopsy-reason p, .next-step-box p { margin: 0; }
.empty-note, .muted { color: var(--muted); font-size: 0.85rem; margin: 0; }
.drawer-summary {
  list-style: none;
  cursor: pointer;
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 0.5rem;
}
.drawer-summary::-webkit-details-marker { display: none; }
.drawer-body { margin-top: 0.9rem; padding-top: 0.9rem; border-top: 1px solid var(--border); }
.toolbar { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 0.65rem; margin-bottom: 0.75rem; }
.search-input {
  flex: 1 1 240px;
  padding: 0.42rem 0.7rem;
  border-radius: 7px;
  border: 1px solid var(--border);
  background: var(--surface-2);
  color: var(--fg);
  font-size: 0.82rem;
  font-family: inherit;
}
.filter-pills { display: flex; flex-wrap: wrap; gap: 0.35rem; }
.filter-pill {
  cursor: pointer;
  padding: 0.28rem 0.6rem;
  border-radius: 999px;
  border: 1px solid var(--border);
  background: var(--surface-2);
  color: var(--muted);
  font-size: 0.75rem;
  font-family: inherit;
}
.filter-pill.is-active { background: var(--cyan-bg); border-color: var(--cyan-bd); color: var(--cyan); font-weight: 600; }
.table-wrap { overflow-x: auto; }
.matrix-table { width: 100%; border-collapse: collapse; font-size: 0.82rem; }
.matrix-table th {
  text-align: left;
  padding: 0.5rem 0.6rem;
  border-bottom: 1px solid var(--border);
  color: var(--muted);
  font-size: 0.73rem;
  text-transform: uppercase;
  letter-spacing: 0.05em;
}
.matrix-table td { padding: 0.55rem 0.6rem; border-bottom: 1px solid var(--border); vertical-align: top; }
.inline-details summary { cursor: pointer; color: var(--muted); }
.proof-detail { margin-top: 0.35rem; word-break: break-word; }
.milestone-list { list-style: none; padding: 0; margin: 0; display: grid; gap: 0.55rem; }
.milestone-item {
  padding: 0.65rem 0.85rem;
  border-radius: 8px;
  border: 1px solid var(--border);
  background: var(--surface-2);
  font-size: 0.83rem;
}
.milestone-crash { border-left: 3px solid var(--amber); background: var(--amber-bg); }
.milestone-main { display: flex; flex-wrap: wrap; align-items: center; gap: 0.45rem; }
.milestone-time { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.76rem; color: var(--muted); }
.agent-pill {
  display: inline-block;
  padding: 0.1rem 0.45rem;
  border-radius: 6px;
  font-size: 0.72rem;
  font-weight: 600;
  border: 1px solid var(--border);
}
.agent-crew { background: var(--slate-bg); color: var(--fg); }
.agent-scout { background: var(--cyan-bg); border-color: var(--cyan-bd); color: var(--cyan); }
.agent-tracer { background: rgba(168, 85, 247, 0.12); border-color: rgba(168, 85, 247, 0.35); color: #C084FC; }
.agent-patcher { background: var(--amber-bg); border-color: var(--amber-bd); color: var(--amber); }
.agent-gatekeeper { background: var(--emerald-bg); border-color: var(--emerald-bd); color: var(--emerald); }
.agent-cli { background: var(--slate-bg); color: var(--muted); }
.milestone-meta { display: flex; flex-wrap: wrap; gap: 0.35rem; margin-top: 0.4rem; }
.meta-chip { font-size: 0.73rem; color: var(--muted); background: var(--surface); border: 1px solid var(--border); padding: 0.08rem 0.42rem; border-radius: 5px; }
.trace-details { margin-top: 0.45rem; font-size: 0.78rem; color: var(--muted); }
.trace-details summary { cursor: pointer; }
.trace-sublist { list-style: none; padding: 0.4rem 0 0; margin: 0; display: grid; gap: 0.25rem; max-height: 240px; overflow-y: auto; }
.trace-subrow { display: flex; flex-wrap: wrap; align-items: center; gap: 0.45rem; }
.raw-drawer { margin-top: 0.9rem; padding-top: 0.85rem; border-top: 1px solid var(--border); }
.raw-log-list { display: grid; gap: 0.3rem; max-height: 320px; overflow-y: auto; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.75rem; }
.raw-log-row { padding: 0.35rem 0.5rem; border-radius: 6px; background: var(--surface-2); border: 1px solid var(--border); word-break: break-word; }
.raw-ts { color: var(--subtle); margin-right: 0.35rem; }
.raw-lvl { font-weight: 700; margin-right: 0.35rem; }
.lvl-info { color: var(--cyan); }
.lvl-warn { color: var(--amber); }
.lvl-error { color: var(--danger); }
.raw-comp { color: var(--muted); margin-right: 0.35rem; }
.limits-list { margin: 0.45rem 0 0; padding-left: 1.2rem; font-size: 0.82rem; color: var(--muted); }
.limits-list li { margin-bottom: 0.3rem; }
@media print {
  body { background: #FFFFFF; color: #0F172A; }
  .navbar { position: static; background: #FFFFFF; border-bottom: 1px solid #CBD5E1; }
  #theme-toggle, #print-report, .toolbar { display: none !important; }
  .panel { border-color: #CBD5E1; background: #FFFFFF; break-inside: avoid; }
}
`;

const DASHBOARD_JS = `
(function () {
  var root = document.documentElement;
  var themeBtn = document.getElementById('theme-toggle');
  function applyTheme(theme) {
    if (theme === 'light') {
      root.setAttribute('data-theme', 'light');
      if (themeBtn) themeBtn.textContent = 'Dark Theme';
    } else {
      root.removeAttribute('data-theme');
      if (themeBtn) themeBtn.textContent = 'Light Theme';
    }
  }
  try {
    applyTheme(window.localStorage.getItem('tracecut-theme') || 'dark');
  } catch (e) {
    applyTheme('dark');
  }
  if (themeBtn) {
    themeBtn.addEventListener('click', function () {
      var next = root.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
      applyTheme(next);
      try { window.localStorage.setItem('tracecut-theme', next); } catch (e) {}
    });
  }

  var copyBtn = document.getElementById('copy-run-id');
  var copyLabel = document.getElementById('copy-run-label');
  if (copyBtn && copyLabel) {
    var originalText = copyLabel.textContent;
    copyBtn.addEventListener('click', function () {
      var fullId = copyBtn.getAttribute('data-copy') || '';
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(fullId).catch(function () {});
      }
      copyLabel.textContent = 'Copied!';
      window.setTimeout(function () { copyLabel.textContent = originalText; }, 1400);
    });
  }

  var printBtn = document.getElementById('print-report');
  if (printBtn) {
    printBtn.addEventListener('click', function () { window.print(); });
  }

  var matrixSearch = document.getElementById('matrix-search');
  var matrixFilters = document.getElementById('matrix-filters');
  var activeMatrixFilter = 'all';
  function filterMatrix() {
    var q = (matrixSearch && matrixSearch.value ? matrixSearch.value : '').trim().toLowerCase();
    var rows = document.querySelectorAll('#matrix-tbody .matrix-row');
    for (var i = 0; i < rows.length; i += 1) {
      var row = rows[i];
      var verdict = row.getAttribute('data-verdict') || '';
      var source = row.getAttribute('data-source') || '';
      var hay = row.getAttribute('data-search') || '';
      var matchesFilter =
        activeMatrixFilter === 'all' ||
        activeMatrixFilter === verdict ||
        activeMatrixFilter === source;
      var matchesSearch = !q || hay.indexOf(q) !== -1;
      row.style.display = matchesFilter && matchesSearch ? '' : 'none';
    }
  }
  if (matrixSearch) {
    matrixSearch.addEventListener('input', filterMatrix);
  }
  if (matrixFilters) {
    matrixFilters.addEventListener('click', function (ev) {
      var btn = ev.target && ev.target.closest ? ev.target.closest('.filter-pill') : null;
      if (!btn) return;
      activeMatrixFilter = btn.getAttribute('data-filter') || 'all';
      var buttons = matrixFilters.querySelectorAll('.filter-pill');
      for (var i = 0; i < buttons.length; i += 1) {
        buttons[i].classList.toggle('is-active', buttons[i] === btn);
      }
      filterMatrix();
    });
  }

  var rawSearch = document.getElementById('raw-log-search');
  var rawFilters = document.getElementById('raw-level-filters');
  var activeRawLevel = 'ALL';
  function filterRawLogs() {
    var q = (rawSearch && rawSearch.value ? rawSearch.value : '').trim().toLowerCase();
    var rows = document.querySelectorAll('#raw-log-list .raw-log-row');
    for (var i = 0; i < rows.length; i += 1) {
      var row = rows[i];
      var lvl = row.getAttribute('data-level') || '';
      var hay = row.getAttribute('data-search') || '';
      var matchesLevel = activeRawLevel === 'ALL' || lvl === activeRawLevel;
      var matchesSearch = !q || hay.indexOf(q) !== -1;
      row.style.display = matchesLevel && matchesSearch ? '' : 'none';
    }
  }
  if (rawSearch) {
    rawSearch.addEventListener('input', filterRawLogs);
  }
  if (rawFilters) {
    rawFilters.addEventListener('click', function (ev) {
      var btn = ev.target && ev.target.closest ? ev.target.closest('.filter-pill') : null;
      if (!btn) return;
      activeRawLevel = btn.getAttribute('data-level') || 'ALL';
      var buttons = rawFilters.querySelectorAll('.filter-pill');
      for (var i = 0; i < buttons.length; i += 1) {
        buttons[i].classList.toggle('is-active', buttons[i] === btn);
      }
      filterRawLogs();
    });
  }
})();
`;

function renderHtmlReport(
  summary: MorningReportSummary,
  records: readonly AlertCheckpointRecord[],
  provenReachable: number,
  timeline: readonly TimelineEvent[],
): string {
  const logoSvg = readBrandLogoSvg();
  const faviconHref = buildFaviconDataUri(logoSvg);
  const limitations = KNOWN_LIMITATIONS.map((item) => `<li>${escapeHtml(item)}</li>`).join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Tracecut Morning Report — ${escapeHtml(summary.targetRepoGithub)}</title>
<link rel="icon" type="image/svg+xml" href="${faviconHref}" />
<style>${DASHBOARD_CSS}</style>
</head>
<body>
${renderNavbar(summary, logoSvg)}
<main class="shell">
  ${renderHeroAndKpis(summary, provenReachable)}
  ${renderVerifiedSection(records, summary.targetRepoPath)}
  ${renderRefusedSection(records)}
  ${renderReachabilityMatrixSection(records)}
  ${renderTimelineSection(timeline)}
  <footer class="panel">
    <h2>What Tracecut Still Gets Wrong</h2>
    <ul class="limits-list">${limitations}</ul>
  </footer>
</main>
<script>${DASHBOARD_JS}</script>
</body>
</html>
`;
}

async function postWebhookDigest(
  webhookUrl: string,
  summary: MorningReportSummary,
  provenReachable: number,
  fetchFn: FetchLike,
): Promise<void> {
  const headline = buildHeadline(summary.totals, provenReachable);
  const text = `Tracecut Morning Report (${summary.targetRepoGithub}): ${headline} | Recoveries: ${summary.crashRecoveryCount}`;
  const response = await fetchFn(webhookUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ text, content: text }),
  });
  if (!response.ok) {
    throw new Error(`Webhook delivery failed with HTTP ${response.status}`);
  }
}

/**
 * Generates `runs/morning-report.html` and `runs/morning-report.md` from checkpoint state
 * and `runs/night-shift.jsonl`, optionally posting a digest to `WEBHOOK_URL`.
 */
export async function generateMorningReport(
  state: CheckpointState,
  config: TracecutConfig,
  options: MorningReportOptions = {},
): Promise<MorningReportSummary> {
  const htmlReportPath = resolve(options.htmlOutputPath ?? resolve(process.cwd(), 'runs', 'morning-report.html'));
  const markdownReportPath = resolve(options.markdownOutputPath ?? resolve(process.cwd(), 'runs', 'morning-report.md'));
  const jsonlPath = resolve(options.jsonlLogPath ?? resolve(process.cwd(), 'runs', 'night-shift.jsonl'));

  const records = Object.values(state.alerts);
  const totals = computeReportTotals(state);
  const provenReachable = countProvenReachable(records);
  const timeline = readTimelineEvents(jsonlPath, state.runId);

  const summary: MorningReportSummary = {
    runId: state.runId,
    generatedAt: options.now?.() ?? new Date().toISOString(),
    startedAt: state.startedAt,
    targetRepoPath: state.targetRepoPath,
    targetRepoGithub: state.targetRepoGithub,
    crashRecoveryCount: state.crashRecoveryCount,
    lastCompletedStep: state.lastCompletedStep,
    totals,
    items: toAlertItems(records),
    htmlReportPath,
    markdownReportPath,
  };

  mkdirSync(dirname(htmlReportPath), { recursive: true });
  mkdirSync(dirname(markdownReportPath), { recursive: true });
  writeFileSync(htmlReportPath, renderHtmlReport(summary, records, provenReachable, timeline), 'utf8');
  writeFileSync(markdownReportPath, renderMarkdownReport(summary, provenReachable, timeline), 'utf8');

  const webhook = options.webhookUrl ?? config.webhookUrl;
  if (webhook) {
    await postWebhookDigest(webhook, summary, provenReachable, options.fetchFn ?? fetch);
  }
  return summary;
}
