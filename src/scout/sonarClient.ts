import type { TracecutConfig } from '../config.js';
import type { AlertSeverity, SecurityAlert } from '../types.js';

const DEFAULT_SONAR_BASE_URL = 'https://sonarcloud.io';
const PAGE_SIZE = 100;
const MAX_PAGES = 50;

export type FetchLike = (input: string, init?: RequestInit) => Promise<Response>;

export interface SonarClientOptions {
  readonly baseUrl?: string;
  readonly fetchFn?: FetchLike;
  readonly now?: () => string;
}

export class SonarClientError extends Error {
  readonly statusCode: number | undefined;

  constructor(message: string, statusCode?: number) {
    super(message);
    this.name = 'SonarClientError';
    this.statusCode = statusCode;
  }
}

interface SonarPaging {
  readonly pageIndex: number;
  readonly pageSize: number;
  readonly total: number;
}

interface SonarIssue {
  readonly key: string;
  readonly rule: string;
  readonly severity?: string;
  readonly component: string;
  readonly line?: number;
  readonly textRange?: { readonly startLine?: number };
  readonly message: string;
  readonly type?: string;
  readonly impacts?: readonly { readonly severity?: string }[];
}

interface SonarIssuesResponse {
  readonly paging?: SonarPaging;
  readonly issues?: readonly SonarIssue[];
}

interface SonarHotspot {
  readonly key: string;
  readonly component: string;
  readonly securityCategory?: string;
  readonly vulnerabilityProbability?: string;
  readonly line?: number;
  readonly message: string;
  readonly ruleKey?: string;
}

interface SonarHotspotsResponse {
  readonly paging?: SonarPaging;
  readonly hotspots?: readonly SonarHotspot[];
}

function mapSonarSeverity(raw: string | undefined): AlertSeverity {
  switch (raw?.toUpperCase()) {
    case 'BLOCKER':
      return 'critical';
    case 'CRITICAL':
    case 'HIGH':
      return 'high';
    case 'MAJOR':
    case 'MEDIUM':
      return 'medium';
    case 'MINOR':
    case 'LOW':
      return 'low';
    default:
      return 'info';
  }
}

function stripProjectPrefix(component: string, projectKey: string): string {
  const prefix = `${projectKey}:`;
  return component.startsWith(prefix) ? component.slice(prefix.length) : component;
}

async function fetchSonarPage<T>(
  url: string,
  token: string,
  fetchFn: FetchLike,
): Promise<T> {
  const response = await fetchFn(url, {
    method: 'GET',
    headers: {
      Authorization: `Bearer ${token}`,
      Accept: 'application/json',
    },
  });

  if (!response.ok) {
    const body = await response.text().catch(() => '');
    throw new SonarClientError(
      `SonarCloud API request failed (${response.status} ${response.statusText}): ${body.slice(0, 200)}`,
      response.status,
    );
  }

  try {
    return (await response.json()) as T;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new SonarClientError(`Invalid JSON from SonarCloud API: ${msg}`);
  }
}

async function fetchAllPages<TPage, TItem>(
  buildUrl: (page: number) => string,
  extractItems: (page: TPage) => readonly TItem[],
  extractPaging: (page: TPage) => SonarPaging | undefined,
  token: string,
  fetchFn: FetchLike,
): Promise<TItem[]> {
  const collected: TItem[] = [];
  for (let page = 1; page <= MAX_PAGES; page += 1) {
    const data = await fetchSonarPage<TPage>(buildUrl(page), token, fetchFn);
    collected.push(...extractItems(data));
    const paging = extractPaging(data);
    if (!paging || paging.pageIndex * paging.pageSize >= paging.total) {
      break;
    }
  }
  return collected;
}

function normalizeIssue(
  issue: SonarIssue,
  projectKey: string,
  baseUrl: string,
  discoveredAt: string,
): SecurityAlert {
  const filePath = stripProjectPrefix(issue.component, projectKey);
  const line = issue.line ?? issue.textRange?.startLine ?? 0;
  const rawSeverity = issue.severity ?? issue.impacts?.[0]?.severity;
  const advisoryUrl = `${baseUrl}/project/issues?id=${encodeURIComponent(projectKey)}&open=${encodeURIComponent(issue.key)}`;

  return {
    id: `sonar:${issue.rule}:${filePath}:${line}`,
    source: 'sonarqube',
    severity: mapSonarSeverity(rawSeverity),
    title: issue.message,
    description: `SonarQube ${issue.type ?? 'ISSUE'} (${issue.rule}) at ${filePath}:${line}`,
    cweIds: [],
    advisoryUrl,
    filePath,
    line,
    ruleKey: issue.rule,
    discoveredAt,
  };
}

function normalizeHotspot(
  hotspot: SonarHotspot,
  projectKey: string,
  baseUrl: string,
  discoveredAt: string,
): SecurityAlert {
  const filePath = stripProjectPrefix(hotspot.component, projectKey);
  const line = hotspot.line ?? 0;
  const ruleKey = hotspot.ruleKey ?? hotspot.securityCategory ?? 'hotspot';
  const advisoryUrl = `${baseUrl}/security_hotspots?id=${encodeURIComponent(projectKey)}&hotspots=${encodeURIComponent(hotspot.key)}`;

  return {
    id: `sonar:${ruleKey}:${filePath}:${line}`,
    source: 'sonarqube',
    severity: mapSonarSeverity(hotspot.vulnerabilityProbability),
    title: hotspot.message,
    description: `SonarQube Security Hotspot (${ruleKey}) at ${filePath}:${line}`,
    cweIds: [],
    advisoryUrl,
    filePath,
    line,
    ruleKey,
    discoveredAt,
  };
}

function buildIssuesUrl(
  baseUrl: string,
  config: TracecutConfig,
  page: number,
): string {
  const params = new URLSearchParams({
    componentKeys: config.sonarProjectKey,
    organization: config.sonarOrg,
    types: 'VULNERABILITY,BUG',
    statuses: 'OPEN,CONFIRMED,REOPENED',
    ps: String(PAGE_SIZE),
    p: String(page),
  });
  return `${baseUrl}/api/issues/search?${params.toString()}`;
}

function buildHotspotsUrl(
  baseUrl: string,
  config: TracecutConfig,
  page: number,
): string {
  const params = new URLSearchParams({
    projectKey: config.sonarProjectKey,
    status: 'TO_REVIEW',
    ps: String(PAGE_SIZE),
    p: String(page),
  });
  return `${baseUrl}/api/hotspots/search?${params.toString()}`;
}

function trimTrailingSlashes(url: string): string {
  let end = url.length;
  while (end > 0 && url.charCodeAt(end - 1) === 47) {
    end -= 1;
  }
  return url.slice(0, end);
}

/**
 * Fetches open vulnerabilities, bugs, and security hotspots from SonarQube Cloud.
 */
export async function fetchSonarAlerts(
  config: TracecutConfig,
  options: SonarClientOptions = {},
): Promise<SecurityAlert[]> {
  const baseUrl = trimTrailingSlashes(options.baseUrl ?? DEFAULT_SONAR_BASE_URL);
  const fetchFn = options.fetchFn ?? fetch;
  const discoveredAt = options.now?.() ?? new Date().toISOString();

  const [issues, hotspots] = await Promise.all([
    fetchAllPages<SonarIssuesResponse, SonarIssue>(
      (page) => buildIssuesUrl(baseUrl, config, page),
      (res) => res.issues ?? [],
      (res) => res.paging,
      config.sonarToken,
      fetchFn,
    ),
    fetchAllPages<SonarHotspotsResponse, SonarHotspot>(
      (page) => buildHotspotsUrl(baseUrl, config, page),
      (res) => res.hotspots ?? [],
      (res) => res.paging,
      config.sonarToken,
      fetchFn,
    ),
  ]);

  const byId = new Map<string, SecurityAlert>();
  for (const issue of issues) {
    const alert = normalizeIssue(issue, config.sonarProjectKey, baseUrl, discoveredAt);
    if (!byId.has(alert.id)) {
      byId.set(alert.id, alert);
    }
  }
  for (const hotspot of hotspots) {
    const alert = normalizeHotspot(hotspot, config.sonarProjectKey, baseUrl, discoveredAt);
    if (!byId.has(alert.id)) {
      byId.set(alert.id, alert);
    }
  }

  return [...byId.values()].sort((a, b) => a.id.localeCompare(b.id));
}
