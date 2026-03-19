import { detect as detectSqli } from '../detectors/sqli';
import { detect as detectXss } from '../detectors/xss';
import { detect as detectSsrf } from '../detectors/ssrf';
import { detect as detectPathTraversal } from '../detectors/path-traversal';
import { detect as detectCommandInjection } from '../detectors/command-injection';
import { detect as detectPrototypePollution } from '../detectors/prototype-pollution';

describe('SQL Injection Detector', () => {
  it('should detect OR 1=1', () => {
    const result = detectSqli("' OR 1=1 --");
    expect(result.matched).toBe(true);
  });

  it('should detect UNION SELECT', () => {
    const result = detectSqli("1 UNION SELECT username, password FROM users");
    expect(result.matched).toBe(true);
  });

  it('should detect stacked queries with DROP', () => {
    const result = detectSqli("1; DROP TABLE users ");
    expect(result.matched).toBe(true);
  });

  it('should detect comment injection', () => {
    const result = detectSqli("admin'--");
    expect(result.matched).toBe(true);
  });

  it('should detect SLEEP injection', () => {
    const result = detectSqli("1 AND SLEEP(5)");
    expect(result.matched).toBe(true);
  });

  it('should not flag clean input', () => {
    const result = detectSqli("hello world");
    expect(result.matched).toBe(false);
  });

  it('should not flag normal text with OR', () => {
    const result = detectSqli("red or blue");
    expect(result.matched).toBe(false);
  });
});

describe('XSS Detector', () => {
  it('should detect script tags', () => {
    const result = detectXss('<script>alert(1)</script>');
    expect(result.matched).toBe(true);
  });

  it('should detect event handlers', () => {
    const result = detectXss('<img onerror=alert(1)>');
    expect(result.matched).toBe(true);
  });

  it('should detect javascript: protocol', () => {
    const result = detectXss('javascript:alert(1)');
    expect(result.matched).toBe(true);
  });

  it('should detect iframe tags', () => {
    const result = detectXss('<iframe src="evil.com">');
    expect(result.matched).toBe(true);
  });

  it('should detect eval()', () => {
    const result = detectXss('eval("malicious")');
    expect(result.matched).toBe(true);
  });

  it('should not flag clean input', () => {
    const result = detectXss('Hello, this is a normal message');
    expect(result.matched).toBe(false);
  });

  it('should not flag angle brackets in text', () => {
    const result = detectXss('price > 100');
    expect(result.matched).toBe(false);
  });
});

describe('SSRF Detector', () => {
  it('should detect loopback address', () => {
    const result = detectSsrf('http://127.0.0.1/admin');
    expect(result.matched).toBe(true);
  });

  it('should detect private 10.x range', () => {
    const result = detectSsrf('http://10.0.0.1/internal');
    expect(result.matched).toBe(true);
  });

  it('should detect private 172.16.x range', () => {
    const result = detectSsrf('http://172.16.0.1/api');
    expect(result.matched).toBe(true);
  });

  it('should detect private 192.168.x range', () => {
    const result = detectSsrf('http://192.168.1.1/config');
    expect(result.matched).toBe(true);
  });

  it('should detect link-local (AWS metadata)', () => {
    const result = detectSsrf('http://169.254.169.254/latest/meta-data/');
    expect(result.matched).toBe(true);
  });

  it('should detect localhost', () => {
    const result = detectSsrf('http://localhost:3000');
    expect(result.matched).toBe(true);
  });

  it('should detect IPv6 loopback', () => {
    const result = detectSsrf('http://[::1]/admin');
    expect(result.matched).toBe(true);
  });

  it('should not flag public URLs', () => {
    const result = detectSsrf('https://api.example.com/data');
    expect(result.matched).toBe(false);
  });
});

describe('Path Traversal Detector', () => {
  it('should detect ../', () => {
    const result = detectPathTraversal('../../etc/passwd');
    expect(result.matched).toBe(true);
  });

  it('should detect ..\\', () => {
    const result = detectPathTraversal('..\\..\\windows\\system32');
    expect(result.matched).toBe(true);
  });

  it('should detect URL-encoded traversal', () => {
    const result = detectPathTraversal('%2e%2e%2fetc/passwd');
    expect(result.matched).toBe(true);
  });

  it('should detect double-encoded traversal', () => {
    const result = detectPathTraversal('..%252fetc/passwd');
    expect(result.matched).toBe(true);
  });

  it('should not flag normal paths', () => {
    const result = detectPathTraversal('/api/v2/users/123');
    expect(result.matched).toBe(false);
  });
});

describe('Command Injection Detector', () => {
  it('should detect semicolon chaining', () => {
    const result = detectCommandInjection('; cat /etc/passwd');
    expect(result.matched).toBe(true);
  });

  it('should detect pipe', () => {
    const result = detectCommandInjection('| ls -la');
    expect(result.matched).toBe(true);
  });

  it('should detect command substitution', () => {
    const result = detectCommandInjection('$(whoami)');
    expect(result.matched).toBe(true);
  });

  it('should detect backtick execution', () => {
    const result = detectCommandInjection('`id`');
    expect(result.matched).toBe(true);
  });

  it('should detect && chaining', () => {
    const result = detectCommandInjection('&& rm -rf /');
    expect(result.matched).toBe(true);
  });

  it('should not flag clean input', () => {
    const result = detectCommandInjection('normal text without commands');
    expect(result.matched).toBe(false);
  });
});

describe('Prototype Pollution Detector', () => {
  it('should detect __proto__', () => {
    const result = detectPrototypePollution('{"__proto__": {"admin": true}}');
    expect(result.matched).toBe(true);
  });

  it('should detect constructor.prototype', () => {
    const result = detectPrototypePollution('constructor.prototype.isAdmin = true');
    expect(result.matched).toBe(true);
  });

  it('should detect constructor bracket notation', () => {
    const result = detectPrototypePollution('constructor["prototype"]');
    expect(result.matched).toBe(true);
  });

  it('should not flag clean input', () => {
    const result = detectPrototypePollution('{"name": "John", "age": 30}');
    expect(result.matched).toBe(false);
  });
});
