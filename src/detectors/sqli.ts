import { DetectorResult } from '../config';

const SQLI_PATTERNS: RegExp[] = [
  /['"].*\bOR\b.*1\s*=\s*1/i,
  /\bUNION\s+SELECT\b/i,
  /;\s*(DROP|DELETE|INSERT|UPDATE)\s/i,
  /['"].*--/,
  /\bSLEEP\s*\(/i,
  /\bWAITFOR\s+DELAY\b/i,
  /\bBENCHMARK\s*\(/i,
  /\bEXEC\s*\(/i,
  /\bSELECT\b.*\bFROM\b.*\bINFORMATION_SCHEMA\b/i,
  /\bCONCAT\s*\(.*\bSELECT\b/i,
];

export function detect(input: string): DetectorResult {
  for (const pattern of SQLI_PATTERNS) {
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
