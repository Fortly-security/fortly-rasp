import { RaspEngine } from '../core';
import { RaspConfig, InspectRequest } from '../config';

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

function makeRequest(overrides?: Partial<InspectRequest>): InspectRequest {
  return {
    method: 'GET',
    path: '/api/test',
    headers: {},
    query: {},
    ip: '1.2.3.4',
    ...overrides,
  };
}

describe('RaspEngine', () => {
  let engine: RaspEngine;

  afterEach(() => {
    if (engine) engine.stop();
  });

  it('should allow clean requests', () => {
    engine = new RaspEngine(makeConfig());
    const result = engine.inspect(makeRequest({ query: { name: 'John' } }));
    expect(result.blocked).toBe(false);
  });

  it('should block SQL injection in protect mode', () => {
    engine = new RaspEngine(makeConfig({ mode: 'protect' }));
    const result = engine.inspect(makeRequest({ query: { id: "1' OR 1=1 --" } }));
    expect(result.blocked).toBe(true);
    expect(result.detector).toBe('sqli');
  });

  it('should detect but not block SQL injection in detect mode', () => {
    const onDetect = jest.fn();
    engine = new RaspEngine(makeConfig({ mode: 'detect', onDetect }));
    const result = engine.inspect(makeRequest({ query: { id: "1' OR 1=1 --" } }));
    expect(result.blocked).toBe(false);
    expect(onDetect).toHaveBeenCalledTimes(1);
    expect(onDetect.mock.calls[0][0].action).toBe('detected');
  });

  it('should block XSS in query params', () => {
    engine = new RaspEngine(makeConfig());
    const result = engine.inspect(makeRequest({ query: { name: '<script>alert(1)</script>' } }));
    expect(result.blocked).toBe(true);
    expect(result.detector).toBe('xss');
  });

  it('should block XSS in body', () => {
    engine = new RaspEngine(makeConfig());
    const result = engine.inspect(
      makeRequest({
        method: 'POST',
        body: { comment: '<script>document.cookie</script>' },
      }),
    );
    expect(result.blocked).toBe(true);
    expect(result.detector).toBe('xss');
  });

  it('should block SSRF in query params', () => {
    engine = new RaspEngine(makeConfig());
    const result = engine.inspect(makeRequest({ query: { url: 'http://127.0.0.1/admin' } }));
    expect(result.blocked).toBe(true);
    expect(result.detector).toBe('ssrf');
  });

  it('should block path traversal in query', () => {
    engine = new RaspEngine(makeConfig());
    const result = engine.inspect(makeRequest({ query: { file: '../../etc/passwd' } }));
    expect(result.blocked).toBe(true);
    expect(result.detector).toBe('pathTraversal');
  });

  it('should block command injection', () => {
    engine = new RaspEngine(makeConfig());
    const result = engine.inspect(makeRequest({ query: { cmd: '; rm -rf /' } }));
    expect(result.blocked).toBe(true);
    expect(result.detector).toBe('commandInjection');
  });

  it('should block prototype pollution', () => {
    engine = new RaspEngine(makeConfig());
    const result = engine.inspect(
      makeRequest({
        method: 'POST',
        body: { key: '__proto__' },
      }),
    );
    expect(result.blocked).toBe(true);
    expect(result.detector).toBe('prototypePollution');
  });

  it('should respect excluded paths', () => {
    engine = new RaspEngine(makeConfig({ exclude: ['/health', '/api/public/*'] }));

    const healthResult = engine.inspect(makeRequest({ path: '/health', query: { id: "' OR 1=1--" } }));
    expect(healthResult.blocked).toBe(false);

    const publicResult = engine.inspect(makeRequest({ path: '/api/public/data', query: { id: "' OR 1=1--" } }));
    expect(publicResult.blocked).toBe(false);
  });

  it('should respect disabled modules', () => {
    engine = new RaspEngine(makeConfig({ modules: { sqli: false } }));
    const result = engine.inspect(makeRequest({ query: { id: "1' OR 1=1 --" } }));
    // SQLi disabled, so it should not detect sqli. But XSS/others might not match this input.
    expect(result.detector).not.toBe('sqli');
  });

  it('should call onBlock callback in protect mode', () => {
    const onBlock = jest.fn();
    engine = new RaspEngine(makeConfig({ onBlock }));
    engine.inspect(makeRequest({ query: { id: "1' OR 1=1 --" } }));
    expect(onBlock).toHaveBeenCalledTimes(1);
    expect(onBlock.mock.calls[0][0].action).toBe('blocked');
  });

  it('should generate unique requestIds', () => {
    engine = new RaspEngine(makeConfig());
    const result1 = engine.inspect(makeRequest());
    const result2 = engine.inspect(makeRequest());
    expect(result1.requestId).not.toBe(result2.requestId);
  });

  it('should handle string body', () => {
    engine = new RaspEngine(makeConfig());
    const result = engine.inspect(
      makeRequest({
        method: 'POST',
        body: "1' OR 1=1 --",
      }),
    );
    expect(result.blocked).toBe(true);
  });

  it('should handle nested object body', () => {
    engine = new RaspEngine(makeConfig());
    const result = engine.inspect(
      makeRequest({
        method: 'POST',
        body: { user: { name: '<script>alert(1)</script>' } },
      }),
    );
    expect(result.blocked).toBe(true);
  });

  it('should inspect suspicious headers', () => {
    engine = new RaspEngine(makeConfig());
    const result = engine.inspect(
      makeRequest({
        headers: { referer: 'http://127.0.0.1/malicious' },
      }),
    );
    expect(result.blocked).toBe(true);
    expect(result.detector).toBe('ssrf');
  });
});
