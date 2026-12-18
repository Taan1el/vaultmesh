import pino, { type DestinationStream, type Logger } from 'pino';

// Values that must never reach a log line. The request serializer below already
// leaves bodies, query strings and headers out; these paths are a second layer
// for anything a future log call might attach.
export const REDACT_PATHS = [
  'req.headers.authorization',
  'req.headers.cookie',
  'req.headers["x-api-key"]',
  'res.headers["set-cookie"]',
  'req.body',
  'req.query',
  'authorization',
  'cookie',
  'password',
  'passphrase',
  'token',
  'secret',
  'share',
  'shares',
  'plaintext',
  'approvalCode',
  'unsealKey',
  '*.authorization',
  '*.cookie',
  '*.password',
  '*.passphrase',
  '*.token',
  '*.secret',
  '*.share',
  '*.shares',
  '*.plaintext',
  '*.approvalCode',
  '*.unsealKey',
  '*.headers.authorization',
  '*.headers.cookie',
];

const LEVELS = new Set(['fatal', 'error', 'warn', 'info', 'debug', 'trace', 'silent']);

/** LOG_LEVEL wins; otherwise logs are silent under test and info elsewhere. */
export function resolveLogLevel(env: NodeJS.ProcessEnv = process.env): string {
  const requested = env.LOG_LEVEL?.trim().toLowerCase();
  if (requested && LEVELS.has(requested)) return requested;
  return env.VITEST || env.NODE_ENV === 'test' ? 'silent' : 'info';
}

export interface LoggerOptions {
  level?: string;
  destination?: DestinationStream;
}

export function createLogger(options: LoggerOptions = {}): Logger {
  return pino(
    {
      level: options.level ?? resolveLogLevel(),
      base: { service: 'vaultmesh' },
      timestamp: pino.stdTimeFunctions.isoTime,
      formatters: { level: (label) => ({ level: label }) },
      redact: { paths: REDACT_PATHS, censor: '[Redacted]' },
    },
    options.destination
  );
}

export const logger = createLogger();
