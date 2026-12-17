import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { analyzeReachabilityBatch } from '../src/tracer/reachability.js';
import type { SecurityAlert } from '../src/types.js';

function writeRepoFile(repoDir: string, relPath: string, content: string): void {
  const fullPath = join(repoDir, relPath);
  mkdirSync(join(fullPath, '..'), { recursive: true });
  writeFileSync(fullPath, content, 'utf8');
}

function makeNpmAlert(packageName: string, advisoryId = '1001'): SecurityAlert {
  return {
    id: `npm:${packageName}:${advisoryId}`,
    source: 'npm_audit',
    severity: 'high',
    title: `Advisory in ${packageName}`,
    description: 'Vulnerability',
    packageName,
    cweIds: ['CWE-1321'],
    discoveredAt: '2026-12-17T18:00:00.000Z',
  };
}

function makeSonarAlert(filePath: string, line: number, ruleKey = 'typescript:S3649'): SecurityAlert {
  return {
    id: `sonar:${ruleKey}:${filePath}:${line}`,
    source: 'sonarqube',
    severity: 'high',
    title: 'Security finding',
    description: 'Finding',
    filePath,
    line,
    ruleKey,
    cweIds: [],
    discoveredAt: '2026-12-17T18:00:00.000Z',
  };
}

describe('TypeScript reachability tracer', () => {
  let repoDir: string;

  beforeEach(() => {
    repoDir = mkdtempSync(join(tmpdir(), 'tracecut-tracer-'));
    writeRepoFile(
      repoDir,
      'package.json',
      JSON.stringify({
        name: 'target-app',
        type: 'module',
        main: 'dist/index.js',
        dependencies: {
          express: '^4.18.0',
          lodash: '^4.17.20',
        },
        devDependencies: {
          'unused-dev-tool': '^1.0.0',
        },
      }),
    );
    writeRepoFile(
      repoDir,
      'package-lock.json',
      JSON.stringify({
        lockfileVersion: 3,
        packages: {
          '': { name: 'target-app' },
          'node_modules/express': {
            version: '4.18.2',
            dependencies: { qs: '6.10.1' },
          },
          'node_modules/qs': { version: '6.10.1' },
        },
      }),
    );
    writeRepoFile(
      repoDir,
      'tsconfig.json',
      JSON.stringify({
        compilerOptions: {
          target: 'ES2023',
          module: 'NodeNext',
          moduleResolution: 'NodeNext',
          strict: true,
        },
      }),
    );

    writeRepoFile(
      repoDir,
      'src/index.ts',
      [
        "import express from 'express';",
        "import { registerUserRoutes } from './routes/users.js';",
        '',
        'export function startServer(): void {',
        '  const app = express();',
        '  registerUserRoutes(app);',
        '}',
        'startServer();',
      ].join('\n'),
    );

    writeRepoFile(
      repoDir,
      'src/routes/users.ts',
      [
        "import { queryUser } from '../db/queries.js';",
        '',
        'export function registerUserRoutes(app: unknown): void {',
        "  void queryUser('alice');",
        '  void app;',
        '}',
        '',
        'export function unusedRouteHelper(): string {',
        "  return 'dead-helper';",
        '}',
      ].join('\n'),
    );

    writeRepoFile(
      repoDir,
      'src/db/queries.ts',
      [
        "import { merge } from 'lodash';",
        "import type { ParsedQs } from 'type-only-pkg';",
        '',
        'export function queryUser(name: string): Record<string, unknown> {',
        '  const base: Record<string, unknown> = { name };',
        '  return merge(base, { active: true }) as Record<string, unknown>;',
        '}',
        'export type UnusedType = ParsedQs;',
      ].join('\n'),
    );

    // Dead-code file: never imported from src/index.ts
    writeRepoFile(
      repoDir,
      'src/legacy/deadScript.ts',
      [
        "import evilPkg from 'dead-code-pkg';",
        '',
        'export function deadEntry(): unknown {',
        '  return evilPkg;',
        '}',
      ].join('\n'),
    );

    // Test file: must be excluded from reachability graph
    writeRepoFile(
      repoDir,
      'src/routes/users.test.ts',
      [
        "import devTool from 'unused-dev-tool';",
        'void devTool;',
      ].join('\n'),
    );
  });

  afterEach(() => {
    rmSync(repoDir, { recursive: true, force: true });
  });

  it('proves reachable direct and transitive npm imports with exact proofPath', () => {
    const results = analyzeReachabilityBatch(repoDir, [
      makeNpmAlert('lodash', '1001'),
      makeNpmAlert('qs', '1002'),
    ]);

    const lodashResult = results[0]!;
    expect(lodashResult.reachable).toBe(true);
    expect(lodashResult.confidence).toBe('deterministic');
    expect(lodashResult.proofPath).toEqual([
      'src/index.ts',
      'src/routes/users.ts',
      'src/db/queries.ts',
      'pkg:lodash (line 1)',
    ]);

    const qsResult = results[1]!;
    expect(qsResult.reachable).toBe(true);
    expect(qsResult.proofPath).toEqual([
      'src/index.ts',
      'pkg:express (line 1)',
      'dep:qs',
    ]);
  });

  it('marks dead-code, type-only, and devDependency-only npm imports as unreachable', () => {
    const results = analyzeReachabilityBatch(repoDir, [
      makeNpmAlert('dead-code-pkg', '2001'),
      makeNpmAlert('type-only-pkg', '2002'),
      makeNpmAlert('unused-dev-tool', '2003'),
    ]);

    expect(results[0]?.reachable).toBe(false);
    expect(results[0]?.reason).toContain('src/legacy/deadScript.ts');

    expect(results[1]?.reachable).toBe(false);

    expect(results[2]?.reachable).toBe(false);
    expect(results[2]?.reason).toContain('devDependencies');
  });

  it('proves reachable Sonar call chain and rejects dead-code / dead-function Sonar alerts', () => {
    const results = analyzeReachabilityBatch(repoDir, [
      makeSonarAlert('src/db/queries.ts', 6),
      makeSonarAlert('src/routes/users.ts', 9),
      makeSonarAlert('src/legacy/deadScript.ts', 4),
    ]);

    const reachableFinding = results[0]!;
    expect(reachableFinding.reachable).toBe(true);
    expect(reachableFinding.confidence).toBe('deterministic');
    expect(reachableFinding.proofPath.length).toBeGreaterThanOrEqual(3);
    expect(reachableFinding.proofPath.at(-1)).toContain('src/db/queries.ts');
    expect(reachableFinding.proofPath.at(-1)).toContain('queryUser');

    const deadFunctionFinding = results[1]!;
    expect(deadFunctionFinding.reachable).toBe(false);
    expect(deadFunctionFinding.reason).toContain('unusedRouteHelper');

    const deadFileFinding = results[2]!;
    expect(deadFileFinding.reachable).toBe(false);
    expect(deadFileFinding.reason).toContain('deadEntry');
  });
});
