import type { Logger } from 'pino';

// pino-http adds these two properties to every request it handles.
declare module 'http' {
  interface IncomingMessage {
    id: string | number | object;
    log: Logger;
  }
}
