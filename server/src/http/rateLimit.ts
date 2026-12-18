import type { RequestHandler } from 'express';
import { rateLimit } from 'express-rate-limit';
import { PROBLEM_TYPES, sendProblem } from './problem.js';

export interface RateLimitSettings {
  /** Window length in milliseconds. */
  windowMs: number;
  /** Requests per window, per client address, for the unseal routes. */
  unseal: number;
  /** Requests per window for the other costly or sensitive routes (seal, key rotation, re-wrap, audit verify, secret reads). */
  sensitive: number;
  /** Requests per window for every other API route. */
  general: number;
}

export const DEFAULT_RATE_LIMITS: RateLimitSettings = {
  windowMs: 60_000,
  unseal: 20,
  sensitive: 30,
  general: 600,
};

function positiveInt(value: string | undefined, fallback: number): number {
  const parsed = value && /^\d+$/.test(value.trim()) ? Number(value) : NaN;
  return Number.isSafeInteger(parsed) && parsed > 0 ? parsed : fallback;
}

export function rateLimitsFromEnv(env: NodeJS.ProcessEnv = process.env): RateLimitSettings {
  return {
    windowMs: positiveInt(env.VAULTMESH_RATE_LIMIT_WINDOW_SECONDS, DEFAULT_RATE_LIMITS.windowMs / 1000) * 1000,
    unseal: positiveInt(env.VAULTMESH_RATE_LIMIT_UNSEAL, DEFAULT_RATE_LIMITS.unseal),
    sensitive: positiveInt(env.VAULTMESH_RATE_LIMIT_SENSITIVE, DEFAULT_RATE_LIMITS.sensitive),
    general: positiveInt(env.VAULTMESH_RATE_LIMIT_GENERAL, DEFAULT_RATE_LIMITS.general),
  };
}

/** Reads VAULTMESH_TRUST_PROXY as a hop count. Default is off; "true" is never accepted. */
export function trustProxyFromEnv(env: NodeJS.ProcessEnv = process.env): number | false {
  const raw = env.VAULTMESH_TRUST_PROXY?.trim();
  if (!raw) return false;
  if (!/^\d+$/.test(raw)) {
    throw new Error('VAULTMESH_TRUST_PROXY must be a whole number of proxy hops, such as 1');
  }
  const hops = Number(raw);
  return hops > 0 ? hops : false;
}

function limiter(max: number, windowMs: number): RequestHandler {
  return rateLimit({
    windowMs,
    limit: max,
    standardHeaders: 'draft-7',
    legacyHeaders: false,
    handler: (req, res) => {
      const retryAfter = Math.max(1, Math.ceil(windowMs / 1000));
      const reset = (req as typeof req & { rateLimit?: { resetTime?: Date } }).rateLimit?.resetTime;
      const seconds = reset ? Math.max(1, Math.ceil((reset.getTime() - Date.now()) / 1000)) : retryAfter;
      sendProblem(req, res, 429, 'Too many requests. Wait before trying again.', {
        type: PROBLEM_TYPES.rateLimited,
        headers: { 'Retry-After': String(seconds) },
      });
    },
  });
}

export interface RateLimiters {
  unseal: RequestHandler;
  sensitive: RequestHandler;
  general: RequestHandler;
}

/** Each call builds fresh counters, so every app instance (and every test) starts at zero. */
export function createRateLimiters(settings: RateLimitSettings): RateLimiters {
  return {
    unseal: limiter(settings.unseal, settings.windowMs),
    sensitive: limiter(settings.sensitive, settings.windowMs),
    general: limiter(settings.general, settings.windowMs),
  };
}
