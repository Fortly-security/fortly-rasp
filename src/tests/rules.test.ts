import { RuleEngine } from '../rules/engine';
import { BUILT_IN_RULES } from '../rules/built-in';
import { Rule, InspectRequest } from '../config';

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

describe('RuleEngine', () => {
  let engine: RuleEngine;

  beforeEach(() => {
    engine = new RuleEngine();
  });

  it('should start with no rules', () => {
    expect(engine.getRules()).toEqual([]);
  });

  it('should set and get rules', () => {
    engine.setRules(BUILT_IN_RULES);
    expect(engine.getRules()).toHaveLength(BUILT_IN_RULES.length);
  });

  it('should match built-in UNION ALL SELECT rule', () => {
    engine.setRules(BUILT_IN_RULES);
    const result = engine.evaluate(makeRequest(), ['1 UNION ALL SELECT * FROM users']);
    expect(result.matched).toBe(true);
    expect(result.rule?.id).toBe('builtin-sqli-union');
  });

  it('should match built-in DROP TABLE rule', () => {
    engine.setRules(BUILT_IN_RULES);
    const result = engine.evaluate(makeRequest(), ['; DROP TABLE users']);
    expect(result.matched).toBe(true);
    expect(result.rule?.id).toBe('builtin-sqli-drop');
  });

  it('should match built-in script tag rule', () => {
    engine.setRules(BUILT_IN_RULES);
    const result = engine.evaluate(makeRequest(), ['<script>alert(1)</script>']);
    expect(result.matched).toBe(true);
    expect(result.rule?.id).toBe('builtin-xss-script');
  });

  it('should match built-in AWS metadata rule', () => {
    engine.setRules(BUILT_IN_RULES);
    const result = engine.evaluate(makeRequest(), ['http://169.254.169.254/latest/meta-data/']);
    expect(result.matched).toBe(true);
    expect(result.rule?.id).toBe('builtin-ssrf-metadata');
  });

  it('should not match clean input', () => {
    engine.setRules(BUILT_IN_RULES);
    const result = engine.evaluate(makeRequest(), ['normal safe input']);
    expect(result.matched).toBe(false);
  });

  it('should filter by method', () => {
    const rules: Rule[] = [
      { id: 'test-post-only', detector: 'sqli', pattern: 'malicious', action: 'block', methods: ['POST'] },
    ];
    engine.setRules(rules);

    const getResult = engine.evaluate(makeRequest({ method: 'GET' }), ['malicious']);
    expect(getResult.matched).toBe(false);

    const postResult = engine.evaluate(makeRequest({ method: 'POST' }), ['malicious']);
    expect(postResult.matched).toBe(true);
  });

  it('should filter by path', () => {
    const rules: Rule[] = [
      { id: 'test-path', detector: 'sqli', pattern: 'malicious', action: 'block', paths: ['/api/admin/*'] },
    ];
    engine.setRules(rules);

    const publicResult = engine.evaluate(makeRequest({ path: '/api/public/data' }), ['malicious']);
    expect(publicResult.matched).toBe(false);

    const adminResult = engine.evaluate(makeRequest({ path: '/api/admin/users' }), ['malicious']);
    expect(adminResult.matched).toBe(true);
  });

  it('should match exact path', () => {
    const rules: Rule[] = [
      { id: 'test-exact', detector: 'xss', pattern: 'evil', action: 'block', paths: ['/api/exact'] },
    ];
    engine.setRules(rules);

    const exactResult = engine.evaluate(makeRequest({ path: '/api/exact' }), ['evil']);
    expect(exactResult.matched).toBe(true);

    const otherResult = engine.evaluate(makeRequest({ path: '/api/exact/sub' }), ['evil']);
    expect(otherResult.matched).toBe(false);
  });

  it('should return the matching payload', () => {
    engine.setRules(BUILT_IN_RULES);
    const result = engine.evaluate(makeRequest(), ['safe', '; DROP TABLE users', 'also safe']);
    expect(result.matched).toBe(true);
    expect(result.payload).toBe('; DROP TABLE users');
  });
});

describe('Built-in Rules', () => {
  it('should have valid rule structure', () => {
    for (const rule of BUILT_IN_RULES) {
      expect(rule.id).toBeTruthy();
      expect(rule.detector).toBeTruthy();
      expect(rule.pattern).toBeTruthy();
      expect(['block', 'detect']).toContain(rule.action);
    }
  });

  it('should have unique IDs', () => {
    const ids = BUILT_IN_RULES.map((r) => r.id);
    expect(new Set(ids).size).toBe(ids.length);
  });

  it('should have valid regex patterns', () => {
    for (const rule of BUILT_IN_RULES) {
      expect(() => new RegExp(rule.pattern, 'i')).not.toThrow();
    }
  });
});
