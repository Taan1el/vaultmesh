import { createApp } from './app.js';
import { createShutdownHandler } from './lifecycle.js';

const PORT = Number(process.env.PORT) || 4005;
// The API has no authentication, so it listens on loopback unless HOST says otherwise.
const HOST = process.env.HOST || '127.0.0.1';
const { app, service, db, log, beginShutdown } = createApp(process.env.VAULTMESH_DB_PATH || undefined);

const server = app.listen(PORT, HOST, () => {
  log.info({ event: 'startup', host: HOST, port: PORT, node: process.version }, 'VaultMesh API listening');
});

server.on('error', (error: NodeJS.ErrnoException) => {
  log.fatal({ event: 'startup.failed', code: error.code }, 'Server could not start');
  process.exit(1);
});

const shutdown = createShutdownHandler({
  server,
  beginShutdown,
  closeResources: () => {
    service.destroy();
    db.close();
  },
  log,
  exit: (code) => process.exit(code),
});
process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));
