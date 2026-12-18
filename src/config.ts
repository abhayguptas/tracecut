import { existsSync, statSync } from 'node:fs';
import { resolve } from 'node:path';
import { z } from 'zod';

const GITHUB_SLUG_REGEX = /^[^/\s]+\/[^/\s]+$/;

const strictBooleanSchema = z
  .enum(['true', 'false'])
  .transform((value) => value === 'true');

const positiveIntSchema = z.coerce
  .number()
  .int('Must be an integer')
  .min(1, 'Must be at least 1');

const nonNegativeIntSchema = z.coerce
  .number()
  .int('Must be an integer')
  .min(0, 'Must be 0 or greater');

const envSchema = z.object({
  TARGET_REPO_PATH: z.string().trim().min(1, 'TARGET_REPO_PATH is required'),
  TARGET_REPO_GITHUB: z
    .string()
    .trim()
    .regex(GITHUB_SLUG_REGEX, 'TARGET_REPO_GITHUB must match owner/repo'),
  SONAR_TOKEN: z.string().trim().min(1, 'SONAR_TOKEN is required'),
  SONAR_PROJECT_KEY: z.string().trim().min(1, 'SONAR_PROJECT_KEY is required'),
  SONAR_ORG: z.string().trim().min(1, 'SONAR_ORG is required'),
  RUN_INTERVAL_MINUTES: positiveIntSchema,
  MAX_TIRION_RETRIES: nonNegativeIntSchema,
  MAX_PATCHES_PER_SWEEP: z.preprocess(
    (val) => (val === undefined || (typeof val === 'string' && val.trim() === '') ? 2 : val),
    positiveIntSchema,
  ),
  OPEN_PRS: strictBooleanSchema,
  WEBHOOK_URL: z
    .string()
    .trim()
    .optional()
    .transform((val) => (val && val.length > 0 ? val : undefined))
    .refine((val) => val === undefined || /^https?:\/\//.test(val), {
      message: 'WEBHOOK_URL must be a valid http(s) URL',
    }),
});

export type TracecutEnv = z.infer<typeof envSchema>;

export interface TracecutConfig {
  readonly targetRepoPath: string;
  readonly targetRepoGithub: string;
  readonly sonarToken: string;
  readonly sonarProjectKey: string;
  readonly sonarOrg: string;
  readonly runIntervalMinutes: number;
  readonly maxTirionRetries: number;
  readonly maxPatchesPerSweep: number;
  readonly openPrs: boolean;
  readonly webhookUrl?: string;
}

export class ConfigValidationError extends Error {
  readonly issues: readonly string[];

  constructor(issues: readonly string[]) {
    super(`Invalid Tracecut configuration:\n- ${issues.join('\n- ')}`);
    this.name = 'ConfigValidationError';
    this.issues = issues;
  }
}

function formatZodIssues(error: z.ZodError): string[] {
  return error.issues.map((issue) => {
    const key = issue.path.length > 0 ? issue.path.join('.') : 'ENV';
    return `${key}: ${issue.message}`;
  });
}

function verifyTargetRepoDirectory(repoPath: string): void {
  if (!existsSync(repoPath)) {
    throw new ConfigValidationError([`TARGET_REPO_PATH does not exist: ${repoPath}`]);
  }
  const stats = statSync(repoPath);
  if (!stats.isDirectory()) {
    throw new ConfigValidationError([`TARGET_REPO_PATH is not a directory: ${repoPath}`]);
  }
}

/**
 * Validates raw environment variables against the strict Tracecut config schema.
 */
export function parseConfig(
  rawEnv: Record<string, string | undefined>,
  options: { readonly verifyRepoExists?: boolean } = {},
): TracecutConfig {
  const result = envSchema.safeParse(rawEnv);
  if (!result.success) {
    throw new ConfigValidationError(formatZodIssues(result.error));
  }

  const parsed = result.data;
  const resolvedRepoPath = resolve(parsed.TARGET_REPO_PATH);
  if (options.verifyRepoExists) {
    verifyTargetRepoDirectory(resolvedRepoPath);
  }

  return {
    targetRepoPath: resolvedRepoPath,
    targetRepoGithub: parsed.TARGET_REPO_GITHUB,
    sonarToken: parsed.SONAR_TOKEN,
    sonarProjectKey: parsed.SONAR_PROJECT_KEY,
    sonarOrg: parsed.SONAR_ORG,
    runIntervalMinutes: parsed.RUN_INTERVAL_MINUTES,
    maxTirionRetries: parsed.MAX_TIRION_RETRIES,
    maxPatchesPerSweep: parsed.MAX_PATCHES_PER_SWEEP,
    openPrs: parsed.OPEN_PRS,
    ...(parsed.WEBHOOK_URL !== undefined ? { webhookUrl: parsed.WEBHOOK_URL } : {}),
  };
}

export interface LoadConfigOptions {
  readonly env?: Record<string, string | undefined>;
  readonly envFilePath?: string;
  readonly verifyRepoExists?: boolean;
}

function maybeLoadEnvFile(envFilePath?: string): void {
  const targetPath = envFilePath ?? resolve(process.cwd(), '.env');
  if (!existsSync(targetPath)) {
    if (envFilePath !== undefined) {
      throw new ConfigValidationError([`Specified env file not found: ${targetPath}`]);
    }
    return;
  }
  process.loadEnvFile(targetPath);
}

/**
 * Loads `.env` if present (unless custom `env` is supplied) and returns validated config.
 */
export function loadConfig(options: LoadConfigOptions = {}): TracecutConfig {
  if (options.env === undefined) {
    maybeLoadEnvFile(options.envFilePath);
  }
  const sourceEnv = options.env ?? process.env;
  return parseConfig(
    sourceEnv,
    options.verifyRepoExists !== undefined
      ? { verifyRepoExists: options.verifyRepoExists }
      : {},
  );
}
