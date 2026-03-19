import { fortlyRasp } from '../middleware/express';
import { RaspConfig } from '../config';

// Mock fetch globally
const originalFetch = global.fetch;
beforeAll(() => {
  global.fetch = jest.fn().mockResolvedValue({ ok: false });
});
afterAll(() => {
  global.fetch = originalFetch;
});

function makeConfig(overrides?: Partial<RaspConfig>): RaspConfig {
  return {
    apiKey: 'test-key',
    mode: 'protect',
    rulesSyncInterval: 999999999,
    telemetryFlushInterval: 999999999,
    ...overrides,
  };
}

describe('Express Middleware', () => {
  afterEach(() => {
    jest.restoreAllMocks();
  });

  it('should call next() for clean requests', () => {
    const middleware = fortlyRasp(makeConfig());
    const req = { method: 'GET', path: '/api/users', headers: {}, query: {}, ip: '1.2.3.4' };
    const res = { status: jest.fn().mockReturnThis(), json: jest.fn() };
    const next = jest.fn();

    middleware(req, res, next);
    expect(next).toHaveBeenCalled();
    expect(res.status).not.toHaveBeenCalled();

    // Stop the engine
    (middleware as any).engine?.stop();
  });

  it('should block malicious requests with 403', () => {
    const middleware = fortlyRasp(makeConfig());
    const req = {
      method: 'GET',
      path: '/api/users',
      headers: {},
      query: { id: "' OR 1=1 --" },
      ip: '1.2.3.4',
    };
    const res = { status: jest.fn().mockReturnThis(), json: jest.fn() };
    const next = jest.fn();

    middleware(req, res, next);
    expect(next).not.toHaveBeenCalled();
    expect(res.status).toHaveBeenCalledWith(403);
    expect(res.json).toHaveBeenCalledWith(
      expect.objectContaining({
        error: 'Request blocked by Fortly RASP',
        detector: expect.any(String),
        requestId: expect.any(String),
      }),
    );

    (middleware as any).engine?.stop();
  });

  it('should allow requests in detect mode', () => {
    const middleware = fortlyRasp(makeConfig({ mode: 'detect' }));
    const req = {
      method: 'GET',
      path: '/api/users',
      headers: {},
      query: { id: "' OR 1=1 --" },
      ip: '1.2.3.4',
    };
    const res = { status: jest.fn().mockReturnThis(), json: jest.fn() };
    const next = jest.fn();

    middleware(req, res, next);
    expect(next).toHaveBeenCalled();
    expect(res.status).not.toHaveBeenCalled();

    (middleware as any).engine?.stop();
  });

  it('should block XSS in POST body', () => {
    const middleware = fortlyRasp(makeConfig());
    const req = {
      method: 'POST',
      path: '/api/comments',
      headers: {},
      query: {},
      body: { comment: '<script>alert("xss")</script>' },
      ip: '1.2.3.4',
    };
    const res = { status: jest.fn().mockReturnThis(), json: jest.fn() };
    const next = jest.fn();

    middleware(req, res, next);
    expect(next).not.toHaveBeenCalled();
    expect(res.status).toHaveBeenCalledWith(403);

    (middleware as any).engine?.stop();
  });

  it('should handle request with connection.remoteAddress as fallback ip', () => {
    const middleware = fortlyRasp(makeConfig());
    const req = {
      method: 'GET',
      path: '/api/test',
      headers: {},
      query: {},
      connection: { remoteAddress: '10.0.0.1' },
    };
    const res = { status: jest.fn().mockReturnThis(), json: jest.fn() };
    const next = jest.fn();

    middleware(req, res, next);
    expect(next).toHaveBeenCalled();

    (middleware as any).engine?.stop();
  });
});
