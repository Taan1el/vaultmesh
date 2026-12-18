import type { Request, Response } from 'express';
import { STATUS_CODES } from 'node:http';

export const PROBLEM_CONTENT_TYPE = 'application/problem+json';

export interface ProblemOptions {
  /** A URI that names the kind of problem. Defaults to "about:blank". */
  type?: string;
  /** Extra response headers, such as Retry-After. */
  headers?: Record<string, string>;
}

/** RFC 9457 body. `error` repeats `detail` so existing clients keep working. */
export interface ProblemBody {
  type: string;
  title: string;
  status: number;
  detail: string;
  instance?: string;
  error: string;
}

export const PROBLEM_TYPES = {
  sealed: 'urn:vaultmesh:problem:vault-sealed',
  rateLimited: 'urn:vaultmesh:problem:rate-limited',
} as const;

function requestId(req: Request): string | undefined {
  const id = (req as Request & { id?: unknown }).id;
  return typeof id === 'string' || typeof id === 'number' ? String(id) : undefined;
}

export function problemBody(req: Request, status: number, detail: string, options: ProblemOptions = {}): ProblemBody {
  const id = requestId(req);
  return {
    type: options.type ?? 'about:blank',
    title: STATUS_CODES[status] ?? 'Error',
    status,
    detail,
    ...(id ? { instance: `urn:vaultmesh:request:${id}` } : {}),
    error: detail,
  };
}

export function sendProblem(req: Request, res: Response, status: number, detail: string, options: ProblemOptions = {}): void {
  for (const [name, value] of Object.entries(options.headers ?? {})) res.setHeader(name, value);
  res.status(status).type(PROBLEM_CONTENT_TYPE).send(JSON.stringify(problemBody(req, status, detail, options)));
}
