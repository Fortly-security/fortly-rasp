import { RaspConfig } from '../config';
import { RaspEngine } from '../core';

export function fortlyRasp(config: RaspConfig) {
  const engine = new RaspEngine(config);

  return async (c: any, next: any): Promise<any> => {
    const url = new URL(c.req.url);
    const headers: Record<string, string> = {};

    if (c.req.raw?.headers && typeof c.req.raw.headers.entries === 'function') {
      for (const [key, value] of c.req.raw.headers.entries()) {
        headers[key] = value;
      }
    }

    const query: Record<string, string> = {};
    for (const [key, value] of url.searchParams.entries()) {
      query[key] = value;
    }

    const result = engine.inspect({
      method: c.req.method,
      path: url.pathname,
      headers,
      query,
      ip: c.req.header?.('cf-connecting-ip') || c.req.header?.('x-forwarded-for') || '',
    });

    if (result.blocked) {
      return c.json(
        {
          error: 'Request blocked by Fortly RASP',
          detector: result.detector,
          requestId: result.requestId,
        },
        403,
      );
    }

    await next();
  };
}
