import crypto from 'node:crypto';
import type { IncomingMessage, ServerResponse } from 'node:http';
import type { Logger } from 'pino';
import { pinoHttp } from 'pino-http';

export const REQUEST_ID_HEADER = 'X-Request-Id';
const REQUEST_ID_PATTERN = /^[A-Za-z0-9._-]{1,64}$/;
const URL_MAX_LENGTH = 200;
const QUIET_PATHS = new Set(['/livez', '/readyz', '/health']);

/** Accepts an incoming X-Request-Id only when it is short and plain; otherwise makes a new one. */
export function requestIdFor(incoming: unknown): string {
  return typeof incoming === 'string' && REQUEST_ID_PATTERN.test(incoming) ? incoming : crypto.randomUUID();
}

/** The path only: query strings can carry approval codes, so they are never logged. */
export function loggablePath(url: string | undefined): string {
  const path = (url ?? '').split('?')[0].replace(/[^\x20-\x7e]/g, '?');
  return path.length > URL_MAX_LENGTH ? `${path.slice(0, URL_MAX_LENGTH)}...` : path;
}

type WithOriginalUrl = IncomingMessage & { originalUrl?: string };

// Express rewrites req.url inside mounted routers; originalUrl keeps the full path.
function urlOf(req: IncomingMessage): string | undefined {
  return (req as WithOriginalUrl).originalUrl ?? req.url;
}

export function requestLogger(log: Logger) {
  return pinoHttp({
    logger: log,
    wrapSerializers: false,
    genReqId: (req: IncomingMessage, res: ServerResponse) => {
      const id = requestIdFor(req.headers['x-request-id']);
      res.setHeader(REQUEST_ID_HEADER, id);
      return id;
    },
    autoLogging: { ignore: (req: IncomingMessage) => QUIET_PATHS.has(loggablePath(urlOf(req))) },
    serializers: {
      // No headers, no body, no query string: a request line is all a log needs.
      req: (req: IncomingMessage) => ({
        id: req.id,
        method: req.method,
        url: loggablePath(urlOf(req)),
      }),
      res: (res: ServerResponse) => ({ statusCode: res.statusCode }),
    },
    customLogLevel: (_req, res, error) => {
      if (error || res.statusCode >= 500) return 'error';
      if (res.statusCode >= 400) return 'warn';
      return 'info';
    },
    customSuccessMessage: (req, res) => `${req.method} ${loggablePath(urlOf(req))} ${res.statusCode}`,
    customErrorMessage: (req, res) => `${req.method} ${loggablePath(urlOf(req))} ${res.statusCode}`,
  });
}
