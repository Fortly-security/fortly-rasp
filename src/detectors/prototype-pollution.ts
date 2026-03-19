import { DetectorResult } from '../config';

const PROTOTYPE_POLLUTION_PATTERNS: RegExp[] = [
  /__proto__/,
  /constructor\s*\.\s*prototype/,
  /constructor\s*\[/,
  /\["__proto__"\]/,
  /\['__proto__'\]/,
  /Object\s*\.\s*assign\s*\(\s*\{\s*\}\s*,/,
];

export function detect(input: string): DetectorResult {
  for (const pattern of PROTOTYPE_POLLUTION_PATTERNS) {
    if (pattern.test(input)) {
      return {
        matched: true,
        pattern: pattern.source,
        payload: input,
      };
    }
  }
  return { matched: false };
}
