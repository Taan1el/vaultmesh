import crypto from 'node:crypto';

export interface SecretRevision {
  id: string;
  version: number;
  kekVersion: number;
  updatedAt: string;
}

/** Strong ETag for a stored secret. It is built from record metadata only, never from the value. */
export function secretEtag(revision: SecretRevision): string {
  const digest = crypto
    .createHash('sha256')
    .update(`${revision.id}|${revision.version}|${revision.kekVersion}|${revision.updatedAt}`)
    .digest('hex')
    .slice(0, 32);
  return `"${digest}"`;
}

/** True when an If-Match header allows the current ETag. Weak tags never match, per RFC 9110. */
export function ifMatchAllows(header: string, current: string): boolean {
  const tags = header.split(',').map((tag) => tag.trim()).filter(Boolean);
  return tags.some((tag) => tag === '*' || tag === current);
}
