import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { ConfigValidationError, loadConfig, parseConfig } from '../src/config.js';

function makeValidEnv(repoPath: string): Record<string, string> {
  return {
    TARGET_REPO_PATH: repoPath,
    TARGET_REPO_GITHUB: 'acme/vulnerable-app',
    SONAR_TOKEN: 'squ_test_token_123',
    SONAR_PROJECT_KEY: 'acme_vulnerable-app',
    SONAR_ORG: 'acme-org',
    RUN_INTERVAL_MINUTES: '30',
    MAX_TIRION_RETRIES: '2',
    OPEN_PRS: 'false',
  };
}

describe('config', () => {
  let tempDir: string;

  beforeEach(() => {
    tempDir = mkdtempSync(join(tmpdir(), 'tracecut-cfg-'));
  });

  afterEach(() => {
    rmSync(tempDir, { recursive: true, force: true });
  });

  it('parses valid environment variables into typed TracecutConfig', () => {
    const config = parseConfig(makeValidEnv(tempDir), { verifyRepoExists: true });

    expect(config).toEqual({
      targetRepoPath: tempDir,
      targetRepoGithub: 'acme/vulnerable-app',
      sonarToken: 'squ_test_token_123',
      sonarProjectKey: 'acme_vulnerable-app',
      sonarOrg: 'acme-org',
      runIntervalMinutes: 30,
      maxTirionRetries: 2,
      maxPatchesPerSweep: 2,
      openPrs: false,
    });

    const customCap = parseConfig({ ...makeValidEnv(tempDir), MAX_PATCHES_PER_SWEEP: '5' });
    expect(customCap.maxPatchesPerSweep).toBe(5);
  });

  it('fails fast with ConfigValidationError when required keys are missing', () => {
    const env = makeValidEnv(tempDir);
    delete env.SONAR_TOKEN;
    delete env.TARGET_REPO_GITHUB;

    expect(() => parseConfig(env)).toThrow(ConfigValidationError);
  });

  it('rejects malformed booleans, github slugs, and invalid numeric bounds', () => {
    const badBool = { ...makeValidEnv(tempDir), OPEN_PRS: 'yes' };
    expect(() => parseConfig(badBool)).toThrow(ConfigValidationError);

    const badSlug = { ...makeValidEnv(tempDir), TARGET_REPO_GITHUB: 'invalid-slug' };
    expect(() => parseConfig(badSlug)).toThrow(ConfigValidationError);

    const badInterval = { ...makeValidEnv(tempDir), RUN_INTERVAL_MINUTES: '0' };
    expect(() => parseConfig(badInterval)).toThrow(ConfigValidationError);

    const badRetries = { ...makeValidEnv(tempDir), MAX_TIRION_RETRIES: '-1' };
    expect(() => parseConfig(badRetries)).toThrow(ConfigValidationError);

    const badMaxPatches = { ...makeValidEnv(tempDir), MAX_PATCHES_PER_SWEEP: '0' };
    expect(() => parseConfig(badMaxPatches)).toThrow(ConfigValidationError);

    const badWebhook = { ...makeValidEnv(tempDir), WEBHOOK_URL: 'not-a-url' };
    expect(() => parseConfig(badWebhook)).toThrow(ConfigValidationError);

    const goodWebhook = parseConfig({ ...makeValidEnv(tempDir), WEBHOOK_URL: 'https://hooks.slack.com/services/T/B/K' });
    expect(goodWebhook.webhookUrl).toBe('https://hooks.slack.com/services/T/B/K');
  });

  it('fails when verifyRepoExists is true and TARGET_REPO_PATH does not exist', () => {
    const missingPath = join(tempDir, 'does-not-exist');
    expect(() =>
      loadConfig({ env: makeValidEnv(missingPath), verifyRepoExists: true }),
    ).toThrow(ConfigValidationError);
  });
});
