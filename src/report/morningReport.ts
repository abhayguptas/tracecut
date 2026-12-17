import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import type { TracecutConfig } from '../config.js';
import type { StructuredLogEntry } from '../logger.js';
import type { FetchLike } from '../scout/sonarClient.js';
import type {
  AlertCheckpointRecord,
  CheckpointState,
  MorningReportAlertItem,
  MorningReportSummary,
  MorningReportTotals,
} from '../types.js';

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
}

const KNOWN_LIMITATIONS: readonly string[] = [
  'Dynamic `require(variable)`, `eval()`, and reflection-based imports cannot be resolved statically by the TypeScript Compiler API.',
  'Reachability analysis currently targets TypeScript/JavaScript source graphs; polyglot monorepos (Python/Go/Rust services) are outside tracer scope.',
  'SonarQube Cloud server-side Quality Gate checks inspect the project branch state unless CI analysis runs on newly pushed fix branches.',
  'Transitive npm advisories inside dynamically loaded plugins may appear unreachable if never statically imported from detected entry points.',
];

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

function renderHtmlTimeline(events: readonly TimelineEvent[]): string {
  if (events.length === 0) {
    return '<p class="muted">No timeline events recorded in <code>runs/night-shift.jsonl</code>.</p>';
  }
  const items = events
    .map((ev) => {
      const cls = ev.isCrashRecovery ? 'timeline-item timeline-crash' : 'timeline-item';
      const badge = ev.isCrashRecovery ? '<span class="badge badge-warn">CRASH + RESUME</span>' : '';
      return `<li class="${cls}"><time>${escapeHtml(ev.timestamp)}</time> <span class="badge">${escapeHtml(ev.component)}</span> ${badge} <span>${escapeHtml(ev.message)}</span></li>`;
    })
    .join('\n');
  return `<ul class="timeline">${items}</ul>`;
}

function renderHtmlVerifiedTable(items: readonly MorningReportAlertItem[]): string {
  const verified = items.filter((i) => i.status === 'pr_opened' || i.status === 'verified');
  if (verified.length === 0) {
    return '<p class="muted">No verified patches or pull requests were produced during this shift.</p>';
  }
  const rows = verified
    .map((item) => {
      const href = safeHref(item.prUrl);
      const prCell = href
        ? `<a href="${escapeHtml(href)}" target="_blank" rel="noopener noreferrer">${escapeHtml(href)}</a>`
        : `<span class="badge badge-ok">${escapeHtml(item.status)}</span>`;
      const proof = escapeHtml(item.callChainSummary ?? item.reason);
      return `<tr><td><code>${escapeHtml(item.alertId)}</code></td><td>${escapeHtml(item.severity)}</td><td>${prCell}</td><td><code>${proof}</code></td></tr>`;
    })
    .join('\n');
  return `<table><thead><tr><th>Alert</th><th>Severity</th><th>Pull Request</th><th>Reachability Proof Path</th></tr></thead><tbody>${rows}</tbody></table>`;
}

function renderHtmlConfessions(items: readonly MorningReportAlertItem[]): string {
  const refused = items.filter((i) => i.status === 'refused');
  const unreachable = items.filter((i) => i.status === 'unreachable');
  const refusedList = refused.length === 0
    ? '<p class="muted">None — no patches were refused during this shift.</p>'
    : `<ul>${refused.map((r) => `<li><strong><code>${escapeHtml(r.alertId)}</code></strong> (${escapeHtml(r.severity)}, ${r.attempts} attempt(s)): ${escapeHtml(r.reason)}</li>`).join('')}</ul>`;
  const unreachableList = unreachable.length === 0
    ? '<p class="muted">No unreachable alerts recorded.</p>'
    : `<ul>${unreachable.map((u) => `<li><strong><code>${escapeHtml(u.alertId)}</code></strong> (${escapeHtml(u.severity)}): ${escapeHtml(u.reason)}</li>`).join('')}</ul>`;

  return `<h3>Refused for Human Review</h3>${refusedList}<h3>Unreachable Noise Safely Silenced</h3>${unreachableList}`;
}

const REPORT_CSS = `
:root {
  --bg: #F6F3EC;
  --card: #FFFDF9;
  --well: #F2EDE3;
  --border: #DDD5C7;
  --fg: #1C1917;
  --muted: #57534E;
  --subtle: #78716C;
  --ok: #1F4E3D;
  --ok-bg: #EBF2EE;
  --warn: #7C5E34;
  --warn-bg: #F5EFE4;
  --warn-border: #DFD3BE;
}
* { box-sizing: border-box; }
body { margin: 0; padding: 2.5rem 1.25rem; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif; background: var(--bg); color: var(--fg); line-height: 1.6; }
main { max-width: 920px; margin: 0 auto; display: grid; gap: 1.25rem; }
.card { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 1.5rem 1.75rem; }
h1 { font-family: Georgia, "Times New Roman", serif; font-size: 1.65rem; font-weight: 400; margin: 0 0 0.5rem; letter-spacing: -0.015em; }
h2 { font-family: Georgia, "Times New Roman", serif; font-size: 1.2rem; font-weight: 400; margin: 0 0 0.85rem; border-bottom: 1px solid #E4DDD0; padding-bottom: 0.45rem; }
h3 { font-size: 0.92rem; font-weight: 600; margin: 1rem 0 0.45rem; color: var(--muted); }
.headline { font-size: 1.02rem; font-weight: 600; color: var(--ok); background: var(--ok-bg); border: 1px solid #BDD1C5; border-radius: 8px; padding: 0.65rem 0.9rem; margin: 0.5rem 0 1rem; }
.meta { display: flex; flex-wrap: wrap; gap: 1.15rem; font-size: 0.88rem; color: var(--muted); }
.stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(145px, 1fr)); gap: 0.75rem; margin-top: 1rem; }
.stat { background: var(--well); border: 1px solid #DFD7C8; border-radius: 8px; padding: 0.75rem 0.9rem; }
.stat span { font-size: 0.8rem; color: var(--subtle); }
.stat strong { display: block; font-size: 1.45rem; color: var(--fg); margin-top: 0.15rem; }
.muted { color: var(--muted); }
code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.84em; background: var(--well); padding: 0.1rem 0.35rem; border-radius: 4px; }
table { width: 100%; border-collapse: collapse; font-size: 0.9rem; }
th { text-align: left; padding: 0.55rem 0.6rem; border-bottom: 1.5px solid var(--border); color: var(--muted); font-weight: 600; font-size: 0.82rem; text-transform: uppercase; letter-spacing: 0.04em; }
td { text-align: left; padding: 0.65rem 0.6rem; border-bottom: 1px solid #E6DFD3; vertical-align: top; }
.timeline { list-style: none; padding: 0; margin: 0; display: grid; gap: 0.5rem; }
.timeline-item { padding: 0.6rem 0.85rem; border-left: 3px solid var(--border); background: var(--well); border-radius: 6px; font-size: 0.88rem; }
.timeline-crash { border-left-color: var(--warn); background: var(--warn-bg); }
.badge { display: inline-block; padding: 0.12rem 0.48rem; border-radius: 999px; font-size: 0.74rem; border: 1px solid var(--border); background: var(--card); color: var(--muted); }
.badge-ok { border-color: #A7C9B5; background: var(--ok-bg); color: var(--ok); font-weight: 600; }
.badge-warn { border-color: var(--warn-border); background: var(--warn-bg); color: var(--warn); font-weight: 600; }
a { color: var(--ok); text-decoration: underline; text-underline-offset: 2px; }
ul { padding-left: 1.2rem; margin: 0.35rem 0 0; }
li { margin-bottom: 0.35rem; }
`;

function renderHtmlReport(
  summary: MorningReportSummary,
  provenReachable: number,
  timeline: readonly TimelineEvent[],
): string {
  const headline = buildHeadline(summary.totals, provenReachable);
  const patchedVerified = summary.totals.verified + summary.totals.prOpened;
  const limitations = KNOWN_LIMITATIONS.map((item) => `<li>${escapeHtml(item)}</li>`).join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Tracecut Morning Report — ${escapeHtml(summary.targetRepoGithub)}</title>
<style>${REPORT_CSS}</style>
</head>
<body>
<main>
  <section class="card">
    <h1>Tracecut Morning Report</h1>
    <p class="headline">${escapeHtml(headline)}</p>
    <div class="meta">
      <span>Repo: <code>${escapeHtml(summary.targetRepoGithub)}</code></span>
      <span>Run: <code>${escapeHtml(summary.runId)}</code></span>
      <span>Recoveries: <strong>${summary.crashRecoveryCount}</strong></span>
      <span>Noise Cut: <strong>${summary.totals.noiseReductionPercent}%</strong></span>
    </div>
    <div class="stats">
      <div class="stat"><span class="muted">Scanned</span><strong>${summary.totals.discovered}</strong></div>
      <div class="stat"><span class="muted">Proven Reachable</span><strong>${provenReachable}</strong></div>
      <div class="stat"><span class="muted">Patched &amp; Verified</span><strong>${patchedVerified}</strong></div>
      <div class="stat"><span class="muted">Refused</span><strong>${summary.totals.refused}</strong></div>
      <div class="stat"><span class="muted">Silenced Noise</span><strong>${summary.totals.unreachable}</strong></div>
    </div>
  </section>
  <section class="card"><h2>Shift Timeline</h2>${renderHtmlTimeline(timeline)}</section>
  <section class="card"><h2>Verified Pull Requests &amp; Fixes</h2>${renderHtmlVerifiedTable(summary.items)}</section>
  <section class="card"><h2>Honest Confessions / Needs Your Coffee</h2>${renderHtmlConfessions(summary.items)}</section>
  <footer class="card"><h2>What Tracecut Still Gets Wrong</h2><ul>${limitations}</ul></footer>
</main>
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
  writeFileSync(htmlReportPath, renderHtmlReport(summary, provenReachable, timeline), 'utf8');
  writeFileSync(markdownReportPath, renderMarkdownReport(summary, provenReachable, timeline), 'utf8');

  const webhook = options.webhookUrl ?? config.webhookUrl;
  if (webhook) {
    await postWebhookDigest(webhook, summary, provenReachable, options.fetchFn ?? fetch);
  }
  return summary;
}
