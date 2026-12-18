import { describe, expect, it } from 'vitest';
import type { TracecutConfig } from '../src/config.js';
import { fetchSonarAlerts, SonarClientError } from '../src/scout/sonarClient.js';

const TEST_CONFIG: TracecutConfig = {
  targetRepoPath: '/repos/demo',
  targetRepoGithub: 'acme/demo',
  sonarToken: 'squ_secret_token',
  sonarProjectKey: 'acme_demo',
  sonarOrg: 'acme-org',
  runIntervalMinutes: 30,
  maxTirionRetries: 2,
  maxPatchesPerSweep: 2,
  openPrs: false,
};

describe('sonarClient scout', () => {
  it('fetches paginated issues and security hotspots and normalizes deterministic IDs', async () => {
    const calledUrls: string[] = [];
    const fetchFn = async (url: string, init?: RequestInit): Promise<Response> => {
      calledUrls.push(url);
      expect(init?.headers).toMatchObject({
        Authorization: 'Bearer squ_secret_token',
      });

      if (url.includes('/api/issues/search') && url.includes('p=1')) {
        return new Response(
          JSON.stringify({
            paging: { pageIndex: 1, pageSize: 100, total: 101 },
            issues: [
              {
                key: 'issue-1',
                rule: 'typescript:S3649',
                severity: 'CRITICAL',
                component: 'acme_demo:src/db/users.ts',
                line: 42,
                message: 'SQL query built from user input',
                type: 'VULNERABILITY',
              },
            ],
          }),
          { status: 200 },
        );
      }
      if (url.includes('/api/issues/search') && url.includes('p=2')) {
        return new Response(
          JSON.stringify({
            paging: { pageIndex: 2, pageSize: 100, total: 101 },
            issues: [
              {
                key: 'issue-2',
                rule: 'typescript:S5122',
                severity: 'MINOR',
                component: 'acme_demo:src/app.ts',
                textRange: { startLine: 12 },
                message: 'Permissive CORS header',
                type: 'VULNERABILITY',
              },
            ],
          }),
          { status: 200 },
        );
      }
      return new Response(
        JSON.stringify({
          paging: { pageIndex: 1, pageSize: 100, total: 1 },
          hotspots: [
            {
              key: 'hotspot-1',
              component: 'acme_demo:src/auth/hash.ts',
              ruleKey: 'typescript:S4790',
              vulnerabilityProbability: 'HIGH',
              line: 19,
              message: 'Weak hash algorithm',
            },
          ],
        }),
        { status: 200 },
      );
    };

    const alerts = await fetchSonarAlerts(TEST_CONFIG, {
      fetchFn,
      now: () => '2026-12-17T18:00:00.000Z',
    });

    expect(calledUrls).toHaveLength(3);
    expect(alerts.map((a) => a.id)).toEqual([
      'sonar:typescript:S3649:src/db/users.ts:42',
      'sonar:typescript:S4790:src/auth/hash.ts:19',
      'sonar:typescript:S5122:src/app.ts:12',
    ]);
    expect(alerts[0]).toMatchObject({
      source: 'sonarqube',
      severity: 'high',
      filePath: 'src/db/users.ts',
      line: 42,
      ruleKey: 'typescript:S3649',
    });
  });

  it('throws SonarClientError on HTTP error responses', async () => {
    const fetchFn = async (): Promise<Response> =>
      new Response('Unauthorized', { status: 401, statusText: 'Unauthorized' });

    await expect(fetchSonarAlerts(TEST_CONFIG, { fetchFn })).rejects.toThrow(SonarClientError);
  });
});
