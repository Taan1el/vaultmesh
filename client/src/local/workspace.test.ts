// @vitest-environment node
import { IDBFactory, IDBObjectStore } from 'fake-indexeddb';
import { beforeEach, describe, expect, it, vi } from 'vitest';

beforeEach(() => { vi.resetModules(); vi.restoreAllMocks(); vi.stubGlobal('indexedDB', new IDBFactory()); });

/** Makes the next put abort its transaction the way a full disk does. */
function failNextPutWithQuota() {
  const original = IDBObjectStore.prototype.put;
  vi.spyOn(IDBObjectStore.prototype, 'put').mockImplementationOnce(function (this: IDBObjectStore, ...args) {
    const result = original.apply(this, args);
    this.transaction.abort();
    Object.defineProperty(this.transaction, 'error', { value: new DOMException('The quota has been exceeded.', 'QuotaExceededError') });
    return result;
  });
}

describe('browser storage failures', () => {
  it('turns a full-disk write into a message that says to export a backup and free space, and keeps the saved record', async () => {
    const store = await import('./workspace');
    await store.saveWorkspace({ ciphertext: 'prior' });
    failNextPutWithQuota();

    const failure = await store.saveWorkspace({ ciphertext: 'too large' }, { expectedRevision: 1 }).catch((error: unknown) => error);
    expect(failure).toBeInstanceOf(store.StorageFullError);
    expect((failure as Error).message).toMatch(/Export an encrypted backup, free some browser storage space/);
    expect((failure as Error).message).toMatch(/values you typed are unchanged/);

    expect(await store.loadWorkspace()).toEqual({ ciphertext: 'prior' });
    // Once space is free the same save goes through.
    await store.saveWorkspace({ ciphertext: 'later' }, { expectedRevision: 1 });
    expect(await store.loadWorkspace()).toEqual({ ciphertext: 'later' });
  });

  it('does the same for the data source setting', async () => {
    const store = await import('./workspace');
    failNextPutWithQuota();
    await expect(store.saveMode('workspace')).rejects.toBeInstanceOf(store.StorageFullError);
  });

  it('leaves other write errors unchanged', async () => {
    const store = await import('./workspace');
    await expect(store.saveWorkspace({}, { expectedRevision: -1 })).rejects.toThrow('non-negative safe integer');
    await store.saveWorkspace({ ciphertext: 'a' });
    await expect(store.saveWorkspace({ ciphertext: 'b' }, { expectedRevision: 5 })).rejects.toThrow('another tab');
  });
});

describe('connection handling', () => {
  it('closes its connection when another tab asks for a newer version, so that tab is not blocked', async () => {
    const store = await import('./workspace');
    await store.saveWorkspace({ ciphertext: 'open' });

    const blocked = vi.fn();
    const upgraded = await new Promise<boolean>((resolve, reject) => {
      const request = indexedDB.open('vaultmesh-local', 2);
      request.onblocked = () => { blocked(); };
      request.onsuccess = () => { request.result.close(); resolve(true); };
      request.onerror = () => reject(request.error);
    });
    expect(upgraded).toBe(true);
    expect(blocked).not.toHaveBeenCalled();
  });

  it('shows a message to close other tabs when an upgrade is blocked', async () => {
    vi.stubGlobal('indexedDB', {
      open: () => {
        const request: { onblocked?: () => void } = {};
        queueMicrotask(() => request.onblocked?.());
        return request;
      },
    });
    const store = await import('./workspace');
    await expect(store.loadMode()).rejects.toThrow('Close other VaultMesh tabs to update browser storage.');
  });
});

describe('storage persistence request', () => {
  const stubStorage = (storage: unknown) => vi.stubGlobal('navigator', { storage });

  it('asks once and reports the answer plainly', async () => {
    const persist = vi.fn(async () => true);
    stubStorage({ persist, persisted: vi.fn(async () => false) });
    const store = await import('./workspace');

    expect(await store.requestPersistence()).toBe('granted');
    expect(await store.requestPersistence()).toBe('granted');
    expect(persist).toHaveBeenCalledTimes(1);
    expect(store.describePersistence('granted')).toMatch(/marked persistent/);
  });

  it('reports a refusal and a browser without support', async () => {
    stubStorage({ persist: vi.fn(async () => false) });
    let store = await import('./workspace');
    expect(await store.requestPersistence()).toBe('denied');
    expect(store.describePersistence('denied')).toMatch(/did not mark this storage persistent.*exported backup/);

    vi.resetModules();
    stubStorage({});
    store = await import('./workspace');
    expect(await store.requestPersistence()).toBe('unsupported');
    expect(store.describePersistence('unsupported')).toMatch(/cannot mark storage persistent/);
  });

  it('does not ask again when the origin is already persistent', async () => {
    const persist = vi.fn(async () => true);
    stubStorage({ persist, persisted: vi.fn(async () => true) });
    const store = await import('./workspace');
    expect(await store.requestPersistence()).toBe('granted');
    expect(persist).not.toHaveBeenCalled();
  });
});
