import express, { NextFunction, Request, Response } from 'express';
import helmet from 'helmet';
import fs from 'node:fs';
import path from 'node:path';
import type { Logger } from 'pino';
import { VaultDatabase } from './db/database.js';
import { VaultService } from './services/vault.service.js';
import { VaultController } from './controllers/vault.controller.js';
import { createVaultRouter } from './routes/api.routes.js';
import { defaultClientDir } from './config.js';
import { logger as defaultLogger } from './logger.js';
import { isVaultError } from '../../shared/errors.js';
import { PROBLEM_TYPES, sendProblem } from './http/problem.js';
import { requestLogger } from './http/requestLog.js';
import {
  createRateLimiters,
  DEFAULT_RATE_LIMITS,
  rateLimitsFromEnv,
  trustProxyFromEnv,
  type RateLimitSettings,
} from './http/rateLimit.js';

interface HttpError {
  type?: string;
  status?: number;
}

export interface AppOptions {
  /** Where log lines go. Defaults to the shared stdout logger. */
  logger?: Logger;
  /** Overrides for the per-client rate limits. Defaults come from VAULTMESH_RATE_LIMIT_* variables. */
  rateLimits?: Partial<RateLimitSettings>;
  /** Number of proxy hops to trust for the client address. Defaults to VAULTMESH_TRUST_PROXY, or off. */
  trustProxy?: number | false;
}

// The largest legitimate body is a secret of 32 KiB. JSON escaping can double
// that (every quote becomes \"), so 128 KiB covers every realistic secret (quotes, newlines, a JSON object value) without allowing bulk uploads.
export const JSON_BODY_LIMIT = '128kb';

// Same policy as the static Pages build (client/localBuild.ts), plus two
// directives that only matter when a server sends it as a header.
const CONTENT_SECURITY_POLICY = {
  useDefaults: false,
  directives: {
    'default-src': ["'self'"],
    'connect-src': ["'self'"],
    'img-src': ["'self'", 'data:', 'blob:'],
    'style-src': ["'self'", "'unsafe-inline'"],
    'font-src': ["'self'"],
    'script-src': ["'self'"],
    'object-src': ["'none'"],
    'base-uri': ["'self'"],
    'form-action': ["'none'"],
    'frame-ancestors': ["'none'"],
  },
};

export function createApp(dbPath?: string, clientDir: string = defaultClientDir, options: AppOptions = {}) {
  const log = options.logger ?? defaultLogger;
  const app = express();
  const db = new VaultDatabase(dbPath);
  const service = new VaultService(db, log);
  const controller = new VaultController(service);
  const limits = createRateLimiters({ ...DEFAULT_RATE_LIMITS, ...rateLimitsFromEnv(), ...options.rateLimits });
  let shuttingDown = false;

  app.disable('x-powered-by');
  // Secret reads must never be answered from a cache, so Express does not add its own ETags.
  app.set('etag', false);
  // Off unless a hop count is set; never `true`, which would let any client spoof its address.
  app.set('trust proxy', options.trustProxy ?? trustProxyFromEnv());

  app.use(requestLogger(log));
  app.use(
    helmet({
      contentSecurityPolicy: CONTENT_SECURITY_POLICY,
      strictTransportSecurity: { maxAge: 31536000, includeSubDomains: true },
      referrerPolicy: { policy: 'strict-origin-when-cross-origin' },
      crossOriginOpenerPolicy: { policy: 'same-origin' },
      xPoweredBy: false,
    })
  );
  app.use((_req, res, next) => {
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    next();
  });

  // Liveness has no dependencies. Readiness pings the database and fails while shutting down.
  app.get('/livez', (_req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    res.json({ status: 'ok' });
  });
  app.get('/readyz', (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    if (shuttingDown) {
      sendProblem(req, res, 503, 'The server is shutting down.');
      return;
    }
    try {
      db.getDb().prepare('SELECT 1').get();
    } catch (error) {
      req.log.error({ event: 'readyz.failed', err: error instanceof Error ? { type: error.name } : undefined }, 'Database ping failed');
      sendProblem(req, res, 503, 'The database is not available.');
      return;
    }
    res.json({ status: 'ok' });
  });
  app.get('/health', (_req, res) => {
    res.json({ status: 'ok', service: 'vaultmesh' });
  });

  // Limits and the no-store header run before the body parser, so a flood of
  // unseal or oversized requests is turned away before any parsing work.
  app.use('/api', (_req, res, next) => {
    res.setHeader('Cache-Control', 'no-store');
    next();
  });
  app.use('/api', limits.general);
  app.use(express.json({ limit: JSON_BODY_LIMIT }));

  // There is no authentication, so two cheap guards matter for a local API:
  // no CORS headers (other sites cannot read responses), and POST bodies must be
  // JSON, which a cross-site form cannot send without a CORS preflight.
  app.use('/api', (req, res, next) => {
    if (req.method === 'POST' && !req.is('application/json')) {
      sendProblem(req, res, 415, 'POST requests must use Content-Type: application/json');
      return;
    }
    next();
  });
  app.use('/api', createVaultRouter(controller, limits));
  app.use('/api', (req, res) => {
    sendProblem(req, res, 404, 'Not found');
  });

  // Serve the built dashboard when it exists (production and Docker).
  if (fs.existsSync(path.join(clientDir, 'index.html'))) {
    app.use(express.static(clientDir));
  }
  app.use((req, res) => {
    sendProblem(req, res, 404, 'Not found');
  });

  app.use((err: unknown, req: Request, res: Response, next: NextFunction) => {
    if (res.headersSent) {
      next(err);
      return;
    }
    if (isVaultError(err)) {
      const type = err.code === 'vault-sealed' ? PROBLEM_TYPES.sealed : undefined;
      if (err.status === 403 || err.status === 503) {
        // The reason is left out: a policy message can name the approval code.
        req.log.warn({ event: 'access.denied', status: err.status }, 'Request denied');
      } else if (err.status === 400) {
        req.log.warn({ event: 'request.invalid', reason: err.message }, 'Request failed validation');
      }
      sendProblem(req, res, err.status, err.message, { type });
      return;
    }
    const httpError = err as HttpError;
    if (httpError?.type === 'entity.parse.failed') {
      req.log.warn({ event: 'request.invalid' }, 'Request body was not valid JSON');
      sendProblem(req, res, 400, 'Request body must be valid JSON');
      return;
    }
    if (httpError?.type === 'entity.too.large') {
      req.log.warn({ event: 'request.too_large' }, 'Request body was too large');
      sendProblem(req, res, 413, 'Request body is too large');
      return;
    }
    if (typeof httpError?.status === 'number' && httpError.status >= 400 && httpError.status < 500) {
      sendProblem(req, res, httpError.status, 'Invalid request');
      return;
    }
    // Log the type and stack only: error objects from the body parser can carry the raw request body.
    req.log.error(
      { event: 'request.failed', err: err instanceof Error ? { type: err.name, stack: err.stack } : { type: 'non-error value thrown' } },
      'Unhandled error'
    );
    sendProblem(req, res, 500, 'Internal server error');
  });

  return {
    app,
    db,
    service,
    controller,
    log,
    /** Makes /readyz answer 503. Called first when the process gets SIGTERM or SIGINT. */
    beginShutdown: () => {
      shuttingDown = true;
    },
    isShuttingDown: () => shuttingDown,
  };
}
