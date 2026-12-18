import { Request, Response } from 'express';
import { VaultService } from '../services/vault.service.js';
import { badRequest, isVaultError } from '../../../shared/errors.js';
import { parseAuditLimit, parseReadSecretOptions, sanitizeActor } from '../../../shared/validation.js';
import type { CreateSecretDto } from '../../../shared/types.js';
import { ifMatchAllows, secretEtag } from '../http/etag.js';
import { sendProblem } from '../http/problem.js';

// A custodian share is "vmshare-<index>-<64 hex characters>", so 256 is generous.
const SHARE_MAX_LENGTH = 256;

// Handlers are synchronous, so Express passes any thrown error to the JSON
// error handler registered in app.ts. Log lines carry actions, actors and
// paths only: never a share, a secret value, an approval code or a query string.
export class VaultController {
  constructor(private vaultService: VaultService) {}

  getStatus = (_req: Request, res: Response): void => {
    res.json(this.vaultService.getState());
  };

  getDemoShares = (_req: Request, res: Response): void => {
    res.json({ shares: this.vaultService.getDemoShares() });
  };

  seal = (req: Request, res: Response): void => {
    const actor = this.actor(req, 'security-operator');
    const state = this.vaultService.seal(actor, this.ip(req));
    req.log.info({ event: 'vault.sealed', actor }, 'Vault sealed');
    res.json({ message: 'Vault sealed', state });
  };

  unseal = (req: Request, res: Response): void => {
    const { share } = req.body ?? {};
    if (!share || typeof share !== 'string') {
      throw badRequest('share is required and must be a string');
    }
    if (share.length > SHARE_MAX_LENGTH) {
      throw badRequest(`share must be at most ${SHARE_MAX_LENGTH} characters`);
    }
    const actor = this.actor(req, 'custodian');
    let progress;
    try {
      progress = this.vaultService.submitUnsealShare(share, actor, this.ip(req));
    } catch (error) {
      if (isVaultError(error)) {
        req.log.warn({ event: 'vault.unseal.failed', actor, status: error.status }, 'Unseal share rejected');
      }
      throw error;
    }
    if (progress.unsealed) {
      req.log.info({ event: 'vault.unsealed', actor }, 'Vault unsealed');
    } else {
      req.log.info({ event: 'vault.unseal.progress', actor, sharesSubmitted: progress.sharesSubmitted }, 'Unseal share accepted');
    }
    res.json(progress);
  };

  resetUnseal = (req: Request, res: Response): void => {
    this.vaultService.resetUnseal();
    req.log.info({ event: 'vault.unseal.reset' }, 'Unseal progress reset');
    res.json({ message: 'Unseal attempts reset' });
  };

  listKeks = (_req: Request, res: Response): void => {
    res.json(this.vaultService.listKekVersions());
  };

  rotateKek = (req: Request, res: Response): void => {
    const actor = this.actor(req, 'security-admin');
    const result = this.vaultService.rotateKek(actor, this.ip(req));
    req.log.info({ event: 'kek.rotated', actor }, 'Key encryption key rotated');
    res.json(result);
  };

  rewrapSecrets = (req: Request, res: Response): void => {
    const actor = this.actor(req, 'security-admin');
    const result = this.vaultService.rewrapSecrets(actor, this.ip(req));
    req.log.info({ event: 'kek.rewrapped', actor, rewrappedCount: result.rewrappedCount }, 'Secrets re-wrapped');
    res.json(result);
  };

  listSecrets = (_req: Request, res: Response): void => {
    res.json(this.vaultService.listSecrets());
  };

  createSecret = (req: Request, res: Response): void => {
    // The service validates the body and applies defaults.
    const body = req.body as CreateSecretDto;
    const actor = this.actor(req, 'developer');
    const secret = this.vaultService.createSecret(body, actor, this.ip(req));
    req.log.info({ event: 'secret.created', actor, path: secret.path }, 'Secret created');
    res.status(201).json(secret);
  };

  readSecret = (req: Request, res: Response): void => {
    const rawPath = this.getWildcardPath(req);
    if (!rawPath) throw badRequest('Path parameter is required');
    const actor = this.actor(req, 'developer');
    const secret = this.vaultService.readSecret(rawPath, actor, this.ip(req), parseReadSecretOptions(req.query));
    req.log.info({ event: 'secret.read', actor, path: secret.path }, 'Secret read');
    res.setHeader('ETag', secretEtag(secret));
    res.json(secret);
  };

  deleteSecret = (req: Request, res: Response): void => {
    const rawPath = this.getWildcardPath(req);
    if (!rawPath) throw badRequest('Path parameter is required');
    const actor = this.actor(req, 'developer');

    // If-Match is optional. When a client sends it, the delete only runs if the
    // stored secret is still the one that client saw.
    const ifMatch = req.headers['if-match'];
    if (typeof ifMatch === 'string' && ifMatch.trim()) {
      const revision = this.vaultService.getSecretRevision(rawPath);
      if (revision && !ifMatchAllows(ifMatch, secretEtag(revision))) {
        res.setHeader('ETag', secretEtag(revision));
        sendProblem(req, res, 412, 'The secret changed since you read it. Read it again before deleting.');
        return;
      }
    }

    const deleted = this.vaultService.deleteSecret(rawPath, actor, this.ip(req));
    req.log.info({ event: 'secret.deleted', actor, path: deleted.path }, 'Secret deleted');
    res.json({ message: 'Secret deleted', path: deleted.path });
  };

  listLeases = (_req: Request, res: Response): void => {
    res.json(this.vaultService.listLeases());
  };

  renewLease = (req: Request, res: Response): void => {
    const id = this.getParam(req.params.id);
    const { incrementSeconds } = req.body ?? {};
    res.json(this.vaultService.renewLease(id, incrementSeconds, this.actor(req, 'client-app'), this.ip(req)));
  };

  revokeLease = (req: Request, res: Response): void => {
    const id = this.getParam(req.params.id);
    res.json(this.vaultService.revokeLease(id, this.actor(req, 'client-app'), this.ip(req)));
  };

  getAuditLog = (req: Request, res: Response): void => {
    const limit = parseAuditLimit(req.query.limit);
    res.json(this.vaultService.getAuditLog(limit));
  };

  verifyAudit = (_req: Request, res: Response): void => {
    res.json(this.vaultService.verifyAuditLedger());
  };

  private actor(req: Request, fallback: string): string {
    return sanitizeActor(req.headers['x-actor'], fallback);
  }

  private ip(req: Request): string {
    return req.ip || '127.0.0.1';
  }

  private getWildcardPath(req: Request): string {
    const param = req.params[0] || (req.params as { path?: string | string[] }).path;
    return Array.isArray(param) ? param.join('/') : param || '';
  }

  private getParam(param: string | string[] | undefined): string {
    return Array.isArray(param) ? param[0] || '' : param || '';
  }
}
