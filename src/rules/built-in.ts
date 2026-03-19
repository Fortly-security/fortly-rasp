import { Rule } from '../config';

export const BUILT_IN_RULES: Rule[] = [
  {
    id: 'builtin-sqli-union',
    detector: 'sqli',
    pattern: '\\bUNION\\s+ALL\\s+SELECT\\b',
    action: 'block',
  },
  {
    id: 'builtin-sqli-drop',
    detector: 'sqli',
    pattern: ';\\s*DROP\\s+TABLE\\b',
    action: 'block',
  },
  {
    id: 'builtin-xss-script',
    detector: 'xss',
    pattern: '<script[^>]*>[\\s\\S]*?</script>',
    action: 'block',
  },
  {
    id: 'builtin-ssrf-metadata',
    detector: 'ssrf',
    pattern: '169\\.254\\.169\\.254',
    action: 'block',
  },
  {
    id: 'builtin-path-etc-passwd',
    detector: 'pathTraversal',
    pattern: '/etc/passwd',
    action: 'block',
  },
  {
    id: 'builtin-cmd-reverse-shell',
    detector: 'commandInjection',
    pattern: '\\b(bash|sh)\\s+-i\\b',
    action: 'block',
  },
];
