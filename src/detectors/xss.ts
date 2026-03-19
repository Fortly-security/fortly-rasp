import { DetectorResult } from '../config';

const XSS_PATTERNS: RegExp[] = [
  /<script[^>]*>/i,
  /\bon\w+\s*=/i,
  /javascript\s*:/i,
  /<iframe/i,
  /<object/i,
  /<embed/i,
  /<svg[^>]*\bon/i,
  /\beval\s*\(/i,
  /\bdocument\s*\.\s*(cookie|write|location)/i,
  /\balert\s*\(/i,
];

export function detect(input: string): DetectorResult {
  for (const pattern of XSS_PATTERNS) {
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
