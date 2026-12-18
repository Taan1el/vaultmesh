import type {
  AuditEntry,
  AuditVerificationResult,
  CreateSecretDto,
  DecryptedSecret,
  KekVersionInfo,
  ReadSecretOptions,
  SecretLease,
  StoredSecret,
  UnsealProgress,
  VaultState,
} from '../../../shared/types';
import { demoApi } from './demoApi';

/** Everything the dashboard needs from a vault backend. */
export interface VaultApi {
  status(): Promise<VaultState>;
  demoShares(): Promise<{ shares: string[] }>;
  seal(): Promise<{ message: string; state: VaultState }>;
  unseal(share: string): Promise<UnsealProgress>;
  resetUnseal(): Promise<{ message: string }>;
  rotateKek(): Promise<KekVersionInfo>;
  rewrapSecrets(): Promise<{ rewrappedCount: number; activeVersion: number }>;
  keks(): Promise<KekVersionInfo[]>;
  secrets(): Promise<StoredSecret[]>;
  readSecret(path: string, options?: ReadSecretOptions): Promise<DecryptedSecret>;
  createSecret(dto: CreateSecretDto): Promise<StoredSecret>;
  deleteSecret(path: string): Promise<{ message: string; path: string }>;
  leases(): Promise<SecretLease[]>;
  renewLease(id: string, incrementSeconds: number): Promise<SecretLease>;
  revokeLease(id: string): Promise<SecretLease>;
  audit(limit?: number): Promise<AuditEntry[]>;
  verifyAudit(): Promise<AuditVerificationResult>;
}

// The API rejects POSTs that are not JSON, so every POST sends this header.
const jsonHeaders = { 'Content-Type': 'application/json' };

async function request<T>(url: string, init?: RequestInit): Promise<T> {
  let response: Response;
  try {
    response = await fetch(url, init);
  } catch {
    throw new Error('Could not reach the VaultMesh API. Check that the server is running.');
  }
  // Errors arrive as application/problem+json (RFC 9457). It is plain JSON, so one parser reads
  // it and any other JSON body. `error` is kept for older servers; `detail` is the standard member.
  const payload = await response.json().catch(() => ({}));

  if (!response.ok) {
    const known = payload && typeof payload === 'object' ? (payload as { error?: unknown; detail?: unknown }) : {};
    const text = typeof known.error === 'string' ? known.error : typeof known.detail === 'string' ? known.detail : '';
    const retryAfter = Number(response.headers?.get?.('Retry-After'));
    const wait = response.status === 429 && Number.isFinite(retryAfter) && retryAfter > 0 ? ` Try again in ${retryAfter} seconds.` : '';
    throw new Error(`${text || `Request failed with status ${response.status}`}${wait}`);
  }

  return payload as T;
}

function post<T>(url: string, body?: unknown): Promise<T> {
  return request<T>(url, {
    method: 'POST',
    headers: jsonHeaders,
    body: body === undefined ? undefined : JSON.stringify(body),
  });
}

/** Encodes each path segment so the wildcard route receives the path unchanged. */
export function secretUrl(path: string): string {
  return `/api/secrets/${path.split('/').map(encodeURIComponent).join('/')}`;
}

function readSecretUrl(path: string, options: ReadSecretOptions = {}): string {
  const params = new URLSearchParams();
  if (options.purpose) params.set('purpose', options.purpose);
  if (options.approvalCode) params.set('approvalCode', options.approvalCode);
  const query = params.toString();
  return `${secretUrl(path)}${query ? `?${query}` : ''}`;
}

export const httpApi: VaultApi = {
  status: () => request('/api/vault/status'),
  demoShares: () => request('/api/vault/demo-shares'),
  seal: () => post('/api/vault/seal'),
  unseal: (share) => post('/api/vault/unseal', { share }),
  resetUnseal: () => post('/api/vault/unseal/reset'),
  rotateKek: () => post('/api/vault/keks/rotate'),
  rewrapSecrets: () => post('/api/vault/keks/rewrap'),
  keks: () => request('/api/vault/keks'),
  secrets: () => request('/api/secrets'),
  readSecret: (path, options) => request(readSecretUrl(path, options)),
  createSecret: (dto) => post('/api/secrets', dto),
  deleteSecret: (path) => request(secretUrl(path), { method: 'DELETE' }),
  leases: () => request('/api/leases'),
  renewLease: (id, incrementSeconds) => post(`/api/leases/${encodeURIComponent(id)}/renew`, { incrementSeconds }),
  revokeLease: (id) => post(`/api/leases/${encodeURIComponent(id)}/revoke`),
  audit: (limit = 8) => request(`/api/audit?limit=${limit}`),
  verifyAudit: () => request('/api/audit/verify'),
};

/** True in the static GitHub Pages build, where the vault runs in the browser. */
export const isDemoMode = import.meta.env.VITE_DEMO_MODE === 'true';

// The one place that picks the backend for the whole dashboard.
export const api: VaultApi = isDemoMode ? demoApi : httpApi;

/** Returns a message once the demo vault could not be saved to browser storage. Only available in demo mode. */
export const storageWarning: (() => string | null) | null = isDemoMode ? () => demoApi.persistenceWarning() : null;

/** Clears the in-browser demo vault. Only available in demo mode. */
export const resetDemoData: (() => Promise<void>) | null = isDemoMode ? () => demoApi.reset() : null;
