import { Router } from 'express';
import { VaultController } from '../controllers/vault.controller.js';
import { allowOnly, leaseIdParam } from '../http/validate.js';
import type { RateLimiters } from '../http/rateLimit.js';

const noInput = allowOnly();

export function createVaultRouter(controller: VaultController, limits: Pick<RateLimiters, 'unseal' | 'sensitive'>): Router {
  const router = Router();

  // Vault Core & Seal Management
  router.get('/vault/status', noInput, controller.getStatus);
  router.get('/vault/demo-shares', noInput, controller.getDemoShares);
  router.post('/vault/seal', limits.sensitive, noInput, controller.seal);
  router.post('/vault/unseal', limits.unseal, allowOnly({ body: ['share'] }), controller.unseal);
  router.post('/vault/unseal/reset', limits.unseal, noInput, controller.resetUnseal);

  // KEK Versioning & Key Rotation
  router.get('/vault/keks', noInput, controller.listKeks);
  router.post('/vault/keks/rotate', limits.sensitive, noInput, controller.rotateKek);
  router.post('/vault/keks/rewrap', limits.sensitive, noInput, controller.rewrapSecrets);

  // Secrets Management
  router.get('/secrets', noInput, controller.listSecrets);
  router.post(
    '/secrets',
    allowOnly({ body: ['path', 'name', 'description', 'plaintext', 'isDynamic', 'ttlSeconds', 'maxTtlSeconds'] }),
    controller.createSecret
  );
  router.get('/secrets/*', limits.sensitive, allowOnly({ query: ['purpose', 'approvalCode'] }), controller.readSecret);
  router.delete('/secrets/*', noInput, controller.deleteSecret);

  // Dynamic Leases
  router.get('/leases', noInput, controller.listLeases);
  router.post('/leases/:id/renew', leaseIdParam, allowOnly({ body: ['incrementSeconds'] }), controller.renewLease);
  router.post('/leases/:id/revoke', leaseIdParam, noInput, controller.revokeLease);

  // Cryptographic Audit Ledger
  router.get('/audit', allowOnly({ query: ['limit'] }), controller.getAuditLog);
  router.get('/audit/verify', limits.sensitive, noInput, controller.verifyAudit);

  return router;
}
