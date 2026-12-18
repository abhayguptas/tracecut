import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { createLogger, type StructuredLogEntry } from '../src/logger.js';

describe('NightShiftLogger', () => {
  let tempDir: string;
  let textLogPath: string;
  let jsonlLogPath: string;

  beforeEach(() => {
    tempDir = mkdtempSync(join(tmpdir(), 'tracecut-log-'));
    textLogPath = join(tempDir, 'runs', 'night-shift.log');
    jsonlLogPath = join(tempDir, 'runs', 'night-shift.jsonl');
  });

  afterEach(() => {
    rmSync(tempDir, { recursive: true, force: true });
  });

  it('writes human-readable lines to .log, structured JSON lines to .jsonl, and mirrors to stdout by default', () => {
    const stdoutSpy = vi.spyOn(process.stdout, 'write').mockImplementation(() => true);
    try {
      const logger = createLogger({
        logFilePath: textLogPath,
        jsonlFilePath: jsonlLogPath,
        component: 'crew',
        runId: 'run-001',
      });

      logger.info('Scout started', { source: 'npm_audit' });
      logger.child('verifier').warn('Gate check retried', { attempt: 2 });

      const textLines = readFileSync(textLogPath, 'utf8').trim().split('\n');
      expect(textLines).toHaveLength(2);
      expect(textLines[0]).toContain('INFO  [crew] [run:run-001] Scout started {"source":"npm_audit"}');
      expect(textLines[1]).toContain('WARN  [verifier] [run:run-001] Gate check retried {"attempt":2}');

      expect(stdoutSpy).toHaveBeenCalledTimes(2);
      expect(String(stdoutSpy.mock.calls[0]?.[0])).toBe(`${textLines[0]}\n`);
      expect(String(stdoutSpy.mock.calls[1]?.[0])).toBe(`${textLines[1]}\n`);

      const jsonLines = readFileSync(jsonlLogPath, 'utf8')
        .trim()
        .split('\n')
        .map((line) => JSON.parse(line) as StructuredLogEntry);

      expect(jsonLines).toHaveLength(2);
      expect(jsonLines[0]?.level).toBe('info');
      expect(jsonLines[0]?.component).toBe('crew');
      expect(jsonLines[0]?.runId).toBe('run-001');
      expect(jsonLines[0]?.context).toEqual({ source: 'npm_audit' });
      expect(jsonLines[1]?.component).toBe('verifier');
      expect(jsonLines[1]?.level).toBe('warn');
    } finally {
      stdoutSpy.mockRestore();
    }
  });
});
