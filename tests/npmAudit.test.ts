import { describe, expect, it } from 'vitest';
import { NpmAuditError, parseNpmAuditReport, runNpmAudit } from '../src/scout/npmAudit.js';

const SAMPLE_NPM_AUDIT_V2 = JSON.stringify({
  auditReportVersion: 2,
  vulnerabilities: {
    express: {
      name: 'express',
      severity: 'high',
      isDirect: true,
      via: ['qs'],
      effects: [],
      range: '4.17.0 - 4.18.2',
      fixAvailable: { name: 'express', version: '4.21.1', isSemVerMajor: false },
    },
    qs: {
      name: 'qs',
      severity: 'high',
      isDirect: false,
      via: [
        {
          source: 1098001,
          name: 'qs',
          dependency: 'qs',
          title: 'qs Prototype Pollution',
          url: 'https://github.com/advisories/GHSA-1234',
          severity: 'high',
          cwe: ['CWE-1321'],
          range: '<6.10.3',
        },
      ],
      effects: ['express'],
      range: '<6.10.3',
      fixAvailable: { name: 'express', version: '4.21.1', isSemVerMajor: false },
    },
    lodash: {
      name: 'lodash',
      severity: 'moderate',
      isDirect: true,
      via: [
        {
          source: 1065432,
          name: 'lodash',
          title: 'Command Injection in lodash',
          url: 'https://github.com/advisories/GHSA-5678',
          severity: 'moderate',
          cwe: ['CWE-77'],
          range: '<4.17.21',
        },
      ],
      effects: [],
      range: '<4.17.21',
      fixAvailable: true,
    },
  },
});

describe('npmAudit scout', () => {
  it('handles non-zero exit code when vulnerabilities are present and normalizes IDs', async () => {
    const alerts = await runNpmAudit('/tmp/fake-repo', {
      runCommand: async () => ({
        stdout: SAMPLE_NPM_AUDIT_V2,
        stderr: '',
        exitCode: 1,
      }),
      now: () => '2026-12-17T18:00:00.000Z',
    });

    expect(alerts).toHaveLength(2);
    expect(alerts[0]).toMatchObject({
      id: 'npm:lodash:1065432',
      source: 'npm_audit',
      severity: 'medium',
      packageName: 'lodash',
      fixedVersion: 'available',
      isDirectDependency: true,
      cweIds: ['CWE-77'],
    });
    expect(alerts[1]).toMatchObject({
      id: 'npm:qs:1098001',
      source: 'npm_audit',
      severity: 'high',
      packageName: 'qs',
      fixedVersion: 'express@4.21.1',
      isDirectDependency: false,
      directDependents: ['express'],
      cweIds: ['CWE-1321'],
    });
  });

  it('throws NpmAuditError when npm audit returns an execution error like ENOLOCK', () => {
    const errorPayload = JSON.stringify({
      error: {
        code: 'ENOLOCK',
        summary: 'npm audit requires an existing package-lock.json',
      },
    });

    expect(() => parseNpmAuditReport(errorPayload, '2026-12-17T18:00:00.000Z')).toThrow(
      NpmAuditError,
    );
  });

  it('throws NpmAuditError on empty stdout or malformed JSON', async () => {
    await expect(
      runNpmAudit('/tmp/fake-repo', {
        runCommand: async () => ({ stdout: '', stderr: 'npm ERR!', exitCode: 1 }),
      }),
    ).rejects.toThrow(NpmAuditError);

    expect(() => parseNpmAuditReport('{bad json', '2026-12-17T18:00:00.000Z')).toThrow(
      NpmAuditError,
    );
  });
});
