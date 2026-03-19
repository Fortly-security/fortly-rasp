import { Rule, InspectRequest } from '../config';

export class RuleEngine {
  private rules: Rule[] = [];

  setRules(rules: Rule[]): void {
    this.rules = rules;
  }

  getRules(): Rule[] {
    return [...this.rules];
  }

  evaluate(request: InspectRequest, inputs: string[]): { matched: boolean; rule?: Rule; payload?: string } {
    for (const rule of this.rules) {
      if (rule.methods && rule.methods.length > 0) {
        if (!rule.methods.includes(request.method.toUpperCase())) {
          continue;
        }
      }

      if (rule.paths && rule.paths.length > 0) {
        const pathMatches = rule.paths.some((p) => {
          if (p.endsWith('*')) {
            return request.path.startsWith(p.slice(0, -1));
          }
          return request.path === p;
        });
        if (!pathMatches) continue;
      }

      const regex = new RegExp(rule.pattern, 'i');
      for (const input of inputs) {
        if (regex.test(input)) {
          return { matched: true, rule, payload: input };
        }
      }
    }

    return { matched: false };
  }
}
