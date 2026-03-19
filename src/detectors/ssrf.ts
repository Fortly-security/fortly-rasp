import { DetectorResult } from '../config';

const SSRF_PATTERNS: RegExp[] = [
  /127\.0\.0\.\d+/,
  /10\.\d+\.\d+\.\d+/,
  /172\.(1[6-9]|2\d|3[01])\./,
  /192\.168\./,
  /169\.254\./,
  /0\.0\.0\.0/,
  /\blocalhost\b/i,
  /\[::1\]/,
  /\[0:0:0:0:0:0:0:1\]/,
  /\bfile:\/\//i,
  /\bgopher:\/\//i,
];

export function detect(input: string): DetectorResult {
  for (const pattern of SSRF_PATTERNS) {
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
