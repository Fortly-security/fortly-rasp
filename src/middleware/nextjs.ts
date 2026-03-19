import { RaspConfig } from '../config';
import { RaspEngine } from '../core';

export function fortlyRasp(config: RaspConfig) {
  const engine = new RaspEngine(config);

  return (request: any): any => {
    const url = new URL(request.url);
    const headers: Record<string, string> = {};

    if (request.headers && typeof request.headers.entries === 'function') {
      for (const [key, value] of request.headers.entries()) {
        headers[key] = value;
      }
    }

    const query: Record<string, string> = {};
    for (const [key, value] of url.searchParams.entries()) {
      query[key] = value;
    }

    const result = engine.inspect({
      method: request.method,
      path: url.pathname,
      headers,
      query,
      ip: request.ip || headers['x-forwarded-for'] || '',
    });

    if (result.blocked) {
      // Return a Response object compatible with Next.js middleware
      return new Response(
        JSON.stringify({
          error: 'Request blocked by Fortly RASP',
          detector: result.detector,
          requestId: result.requestId,
        }),
        {
          status: 403,
          headers: { 'Content-Type': 'application/json' },
        },
      );
    }

    return undefined;
  };
}
