import { RaspConfig } from '../config';
import { RaspEngine } from '../core';

export function fortlyRasp(config: RaspConfig) {
  const engine = new RaspEngine(config);

  return (fastify: any, _opts: any, done: any): void => {
    fastify.addHook('onRequest', async (request: any, reply: any) => {
      const result = engine.inspect({
        method: request.method,
        path: request.url.split('?')[0],
        headers: request.headers,
        body: request.body,
        query: request.query,
        ip: request.ip || '',
      });

      if (result.blocked) {
        reply.status(403).send({
          error: 'Request blocked by Fortly RASP',
          detector: result.detector,
          requestId: result.requestId,
        });
      }
    });

    done();
  };
}
