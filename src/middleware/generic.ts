import { RaspConfig } from '../config';
import { RaspEngine } from '../core';
import { IncomingMessage, ServerResponse } from 'http';

export function fortlyRasp(config: RaspConfig) {
  const engine = new RaspEngine(config);

  return (req: IncomingMessage, res: ServerResponse, next?: () => void): void => {
    const url = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
    const headers: Record<string, string> = {};
    for (const [key, value] of Object.entries(req.headers)) {
      if (typeof value === 'string') {
        headers[key] = value;
      }
    }

    const query: Record<string, string> = {};
    for (const [key, value] of url.searchParams.entries()) {
      query[key] = value;
    }

    const result = engine.inspect({
      method: req.method || 'GET',
      path: url.pathname,
      headers,
      query,
      ip: req.socket?.remoteAddress || '',
    });

    if (result.blocked) {
      res.writeHead(403, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          error: 'Request blocked by Fortly RASP',
          detector: result.detector,
          requestId: result.requestId,
        }),
      );
      return;
    }

    if (next) next();
  };
}
