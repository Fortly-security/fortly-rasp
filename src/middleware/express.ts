import { RaspConfig } from '../config';
import { RaspEngine } from '../core';

export function fortlyRasp(config: RaspConfig) {
  const engine = new RaspEngine(config);

  const middleware = (req: any, res: any, next: any): void => {
    const result = engine.inspect({
      method: req.method,
      path: req.path || req.url,
      headers: req.headers,
      body: req.body,
      query: req.query,
      ip: req.ip || req.connection?.remoteAddress || '',
    });

    if (result.blocked) {
      res.status(403).json({
        error: 'Request blocked by Fortly RASP',
        detector: result.detector,
        requestId: result.requestId,
      });
      return;
    }

    next();
  };

  (middleware as any).engine = engine;
  return middleware;
}
