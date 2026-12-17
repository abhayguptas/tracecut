import { runOvernightLoop } from './agents/crew.js';
import { loadConfig } from './config.js';
import { createLogger } from './logger.js';

export interface CliFlags {
  readonly resume: boolean;
  readonly once: boolean;
  readonly help: boolean;
}

export function parseCliArgs(argv: readonly string[]): CliFlags {
  return {
    resume: argv.includes('--resume'),
    once: argv.includes('--once'),
    help: argv.includes('--help') || argv.includes('-h'),
  };
}

function printUsage(): void {
  process.stdout.write(
    [
      'Usage: tracecut [--once] [--resume] [--help]',
      '',
      'Options:',
      '  --once     Run a single overnight triage/patch/verify sweep and exit',
      '  --resume   Resume from state/run-state.json after a crash or interruption',
      '  --help     Show this help message',
      '',
    ].join('\n'),
  );
}

async function main(): Promise<void> {
  const flags = parseCliArgs(process.argv.slice(2));
  if (flags.help) {
    printUsage();
    return;
  }

  const config = loadConfig({ verifyRepoExists: true });
  const logger = createLogger({ component: 'cli', echoToConsole: true });
  const controller = new AbortController();

  const onShutdown = (signalName: string): void => {
    logger.warn(`Received ${signalName}, stopping gracefully...`);
    controller.abort();
  };
  process.once('SIGINT', () => onShutdown('SIGINT'));
  process.once('SIGTERM', () => onShutdown('SIGTERM'));

  const summary = await runOvernightLoop(config, {
    once: flags.once,
    resume: flags.resume,
    signal: controller.signal,
  });

  logger.info('Tracecut sweep finished', {
    runId: summary.runId,
    discovered: summary.totals.discovered,
    unreachable: summary.totals.unreachable,
    verified: summary.totals.verified,
    refused: summary.totals.refused,
    prOpened: summary.totals.prOpened,
  });
}

const isEntrypoint = process.argv[1]?.endsWith('index.js') || process.argv[1]?.endsWith('index.ts');
if (isEntrypoint) {
  main().catch((err: unknown) => {
    const message = err instanceof Error ? err.stack ?? err.message : String(err);
    process.stderr.write(`Fatal Tracecut error: ${message}\n`);
    process.exitCode = 1;
  });
}
