import { DetectorResult } from '../config';

const COMMAND_INJECTION_PATTERNS: RegExp[] = [
  /;\s*\w+/,
  /\|\s*\w+/,
  /\$\(/,
  /`[^`]+`/,
  /&&\s*\w+/,
  /\|\|\s*\w+/,
  />\s*\/\w+/,
  /\bwget\b/i,
  /\bcurl\b/i,
  /\bnc\b\s+-/,
];

export function detect(input: string): DetectorResult {
  for (const pattern of COMMAND_INJECTION_PATTERNS) {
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
