import type { Server } from 'node:http';
import type { Logger } from 'pino';

export const SHUTDOWN_TIMEOUT_MS = 10_000;

export interface ShutdownDeps {
  server: Pick<Server, 'close' | 'closeIdleConnections' | 'closeAllConnections'>;
  /** Marks /readyz as failing so a load balancer stops sending traffic. */
  beginShutdown: () => void;
  /** Stops timers and closes the database. */
  closeResources: () => void;
  log: Logger;
  exit: (code: number) => void;
  timeoutMs?: number;
}

/**
 * Returns the function to run on SIGTERM and SIGINT. It fails readiness, stops
 * accepting connections, closes idle keep-alive sockets, closes the database
 * once requests are done, and forces an exit if that takes longer than the timeout.
 * Calling it again while a shutdown is running does nothing.
 */
export function createShutdownHandler(deps: ShutdownDeps): (signal: string) => void {
  const { server, beginShutdown, closeResources, log, exit, timeoutMs = SHUTDOWN_TIMEOUT_MS } = deps;
  let started = false;

  return (signal: string) => {
    if (started) return;
    started = true;
    log.info({ event: 'shutdown.start', signal }, 'Shutting down');
    beginShutdown();

    const forceTimer = setTimeout(() => {
      log.error({ event: 'shutdown.forced', timeoutMs }, 'Shutdown timed out; closing remaining connections');
      server.closeAllConnections();
      try {
        closeResources();
      } catch {
        // The process is exiting either way.
      }
      exit(1);
    }, timeoutMs);
    forceTimer.unref();

    server.close((error?: Error) => {
      clearTimeout(forceTimer);
      try {
        closeResources();
      } catch (closeError) {
        log.error(
          { event: 'shutdown.failed', err: closeError instanceof Error ? { type: closeError.name, stack: closeError.stack } : undefined },
          'Closing resources failed'
        );
        exit(1);
        return;
      }
      if (error) {
        log.error({ event: 'shutdown.failed', err: { type: error.name } }, 'Server close reported an error');
        exit(1);
        return;
      }
      log.info({ event: 'shutdown.complete' }, 'Shutdown complete');
      exit(0);
    });
    server.closeIdleConnections();
  };
}
