import { appendFileSync, mkdirSync } from 'node:fs';
import { dirname, resolve } from 'node:path';

export type LogLevel = 'debug' | 'info' | 'warn' | 'error';

export type LogContext = Readonly<Record<string, unknown>>;

export interface StructuredLogEntry {
  readonly timestamp: string;
  readonly level: LogLevel;
  readonly component: string;
  readonly message: string;
  readonly runId?: string;
  readonly context?: LogContext;
}

export interface LoggerOptions {
  readonly logFilePath?: string;
  readonly jsonlFilePath?: string;
  readonly component?: string;
  readonly runId?: string;
  readonly echoToConsole?: boolean;
}

export interface NightShiftLogger {
  log(level: LogLevel, message: string, context?: LogContext): void;
  debug(message: string, context?: LogContext): void;
  info(message: string, context?: LogContext): void;
  warn(message: string, context?: LogContext): void;
  error(message: string, context?: LogContext): void;
  child(component: string): NightShiftLogger;
}

const DEFAULT_TEXT_LOG_PATH = resolve(process.cwd(), 'runs', 'night-shift.log');
const DEFAULT_JSONL_LOG_PATH = resolve(process.cwd(), 'runs', 'night-shift.jsonl');

function ensureLogDirectories(textPath: string, jsonlPath: string): void {
  mkdirSync(dirname(textPath), { recursive: true });
  mkdirSync(dirname(jsonlPath), { recursive: true });
}

function formatHumanLine(entry: StructuredLogEntry): string {
  const levelTag = entry.level.toUpperCase().padEnd(5, ' ');
  const runPart = entry.runId !== undefined ? ` [run:${entry.runId}]` : '';
  const contextPart =
    entry.context !== undefined && Object.keys(entry.context).length > 0
      ? ` ${JSON.stringify(entry.context)}`
      : '';
  return `[${entry.timestamp}] ${levelTag} [${entry.component}]${runPart} ${entry.message}${contextPart}\n`;
}

function writeDualEntry(
  textPath: string,
  jsonlPath: string,
  entry: StructuredLogEntry,
  echoToConsole: boolean,
): void {
  ensureLogDirectories(textPath, jsonlPath);
  const humanLine = formatHumanLine(entry);
  const jsonLine = `${JSON.stringify(entry)}\n`;

  appendFileSync(textPath, humanLine, 'utf8');
  appendFileSync(jsonlPath, jsonLine, 'utf8');

  if (echoToConsole) {
    const stream = entry.level === 'error' || entry.level === 'warn'
      ? process.stderr
      : process.stdout;
    stream.write(humanLine);
  }
}

function buildLogEntry(
  level: LogLevel,
  component: string,
  message: string,
  runId: string | undefined,
  context: LogContext | undefined,
): StructuredLogEntry {
  return {
    timestamp: new Date().toISOString(),
    level,
    component,
    message,
    ...(runId !== undefined ? { runId } : {}),
    ...(context !== undefined ? { context } : {}),
  };
}

/**
 * Creates a crash-safe dual logger writing synchronously to both
 * `runs/night-shift.log` (human-readable) and `runs/night-shift.jsonl` (JSONL).
 */
export function createLogger(options: LoggerOptions = {}): NightShiftLogger {
  const textPath = resolve(options.logFilePath ?? DEFAULT_TEXT_LOG_PATH);
  const jsonlPath = resolve(options.jsonlFilePath ?? DEFAULT_JSONL_LOG_PATH);
  const component = options.component ?? 'tracecut';
  const runId = options.runId;
  const echoToConsole = options.echoToConsole ?? false;

  const log = (level: LogLevel, message: string, context?: LogContext): void => {
    const entry = buildLogEntry(level, component, message, runId, context);
    writeDualEntry(textPath, jsonlPath, entry, echoToConsole);
  };

  return {
    log,
    debug: (message, context) => log('debug', message, context),
    info: (message, context) => log('info', message, context),
    warn: (message, context) => log('warn', message, context),
    error: (message, context) => log('error', message, context),
    child: (childComponent) =>
      createLogger({
        logFilePath: textPath,
        jsonlFilePath: jsonlPath,
        component: childComponent,
        echoToConsole,
        ...(runId !== undefined ? { runId } : {}),
      }),
  };
}
